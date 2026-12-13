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
#include <QFile>
#include <QFileDialog>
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

#include <algorithm>
#include <cctype>
#include <set>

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

QString QsbDialog::buildPublicShareBundleJson(const QString& address,
                                              const QString& scriptPubKeyHex,
                                              int scriptSize,
                                              const QString& config)
{
    UniValue bundle(UniValue::VOBJ);
    bundle.pushKV("protocol", "QSB");
    bundle.pushKV("config", config.toStdString());
    bundle.pushKV("address", address.toStdString());
    bundle.pushKV("scriptPubKey", scriptPubKeyHex.toStdString());
    bundle.pushKV("script_size", scriptSize);
    bundle.pushKV("contains_preimages", false);
    bundle.pushKV("note",
        "Public-only QSB funding bundle (zero secret HORS preimages). "
        "Safe to share with a sender to construct a bare QSB funding output.");
    return QString::fromStdString(bundle.write(2));
}

namespace {
bool scanValueForForbiddenKeys(const UniValue& val, QString& errOut)
{
    static const std::set<std::string> forbidden_substrings = {
        "preimage", "secret", "privkey", "private_key", "seed", "mnemonic", "xprv", "wif"
    };
    if (val.isObject()) {
        for (const std::string& key : val.getKeys()) {
            std::string lower = key;
            std::transform(lower.begin(), lower.end(), lower.begin(),
                           [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            if (lower != "contains_preimages") {
                for (const std::string& bad : forbidden_substrings) {
                    if (lower.find(bad) != std::string::npos) {
                        errOut = QObject::tr("Refusing to export grind bundle: unexpected sensitive field '%1'.")
                                     .arg(QString::fromStdString(key));
                        return false;
                    }
                }
            }
            if (!scanValueForForbiddenKeys(val[key], errOut)) return false;
        }
    } else if (val.isArray()) {
        for (size_t i = 0; i < val.size(); ++i) {
            if (!scanValueForForbiddenKeys(val[i], errOut)) return false;
        }
    }
    return true;
}
} // namespace

bool QsbDialog::validatePublicGrindBundle(const UniValue& bundle, QString& errOut)
{
    if (!bundle.isObject()) {
        errOut = QObject::tr("Grind bundle is not a JSON object.");
        return false;
    }

    const UniValue& containsPreimages = find_value(bundle, "contains_preimages");
    if (!containsPreimages.isBool() || containsPreimages.get_bool()) {
        errOut = QObject::tr("Refusing to export grind bundle: contains_preimages must be explicitly false.");
        return false;
    }

    if (!scanValueForForbiddenKeys(bundle, errOut)) {
        return false;
    }

    const UniValue& fullScript = find_value(bundle, "full_script_hex");
    const UniValue& pinSig = find_value(bundle, "pin_sig");
    if (!fullScript.isStr() || fullScript.get_str().empty() ||
        !pinSig.isStr() || pinSig.get_str().empty()) {
        errOut = QObject::tr("Grind bundle is missing required full_script_hex or pin_sig fields.");
        return false;
    }

    return true;
}

bool QsbDialog::buildOmniClassCPayloadHex(const QString& rawSimpleSendHex,
                                          QString& classCHexOut,
                                          QString& errOut)
{
    const QString cleaned = rawSimpleSendHex.trimmed().toLower();
    if (cleaned.isEmpty() || (cleaned.size() % 2) != 0) {
        errOut = QObject::tr("Omni payload hex must be non-empty and even-length.");
        return false;
    }
    static const QRegularExpression hexRe(QStringLiteral("^[0-9a-f]+$"));
    if (!hexRe.match(cleaned).hasMatch()) {
        errOut = QObject::tr("Omni payload contains non-hex characters.");
        return false;
    }
    const QString prefixed = cleaned.startsWith(QStringLiteral("6f6d6e69"))
        ? cleaned
        : (QStringLiteral("6f6d6e69") + cleaned);
    if (prefixed.size() / 2 > 80) {
        errOut = QObject::tr("Encoded Omni Class C OP_RETURN payload exceeds 80-byte relay limit.");
        return false;
    }
    classCHexOut = prefixed;
    return true;
}

bool QsbDialog::validateOpReturnPayloadHex(const QString& payloadHex,
                                           QString& kindOut,
                                           QString& errOut)
{
    const QString cleaned = payloadHex.trimmed().toLower();
    if (cleaned.isEmpty()) {
        kindOut = QObject::tr("none (plain BTC QSB spend)");
        return true;
    }
    if ((cleaned.size() % 2) != 0) {
        errOut = QObject::tr("OP_RETURN payload hex must have even length.");
        return false;
    }
    static const QRegularExpression hexRe(QStringLiteral("^[0-9a-f]+$"));
    if (!hexRe.match(cleaned).hasMatch()) {
        errOut = QObject::tr("OP_RETURN payload contains non-hex characters.");
        return false;
    }
    const int nBytes = cleaned.size() / 2;
    if (nBytes > 80) {
        errOut = QObject::tr("OP_RETURN payload (%1 bytes) exceeds standard 80-byte relay limit.").arg(nBytes);
        return false;
    }
    if (cleaned.startsWith(QStringLiteral("6f6d6e69"))) {
        kindOut = QObject::tr("Omni Class C / Shielded Peg-in (%1 bytes)").arg(nBytes);
    } else if (cleaned.startsWith(QStringLiteral("4d534331")) && nBytes == 48) {
        kindOut = QObject::tr("Shielded Pool MSC1 checkpoint anchor (48 bytes)");
    } else {
        kindOut = QObject::tr("Custom OP_RETURN payload (%1 bytes)").arg(nBytes);
    }
    return true;
}

bool QsbDialog::parseGpuSolutionJson(const QString& jsonText,
                                     quint32& locktimeOut,
                                     quint32& sequenceOut,
                                     std::vector<int>& round1Out,
                                     std::vector<int>& round2Out,
                                     QString& errOut)
{
    UniValue doc;
    if (!doc.read(jsonText.toStdString()) || !doc.isObject()) {
        errOut = QObject::tr("GPU solution file is not a valid JSON object.");
        return false;
    }

    auto readU32Field = [&](const char* k1, const char* k2, quint32& out, bool required, quint32 defVal) -> bool {
        const UniValue& v1 = find_value(doc, k1);
        const UniValue& v = !v1.isNull() ? v1 : (k2 ? find_value(doc, k2) : NullUniValue);
        if (v.isNull()) {
            if (required) {
                errOut = QObject::tr("GPU solution JSON is missing required field '%1'.").arg(QString::fromLatin1(k1));
                return false;
            }
            out = defVal;
            return true;
        }
        if (!v.isNum()) {
            errOut = QObject::tr("GPU solution field '%1' must be an unsigned 32-bit integer.").arg(QString::fromLatin1(k1));
            return false;
        }
        const int64_t raw = v.getInt<int64_t>();
        if (raw < 0 || raw > 0xffffffffLL) {
            errOut = QObject::tr("GPU solution field '%1' is out of uint32 range.").arg(QString::fromLatin1(k1));
            return false;
        }
        out = static_cast<quint32>(raw);
        return true;
    };

    auto readIndicesField = [&](const char* k1, const char* k2, std::vector<int>& out) -> bool {
        out.clear();
        const UniValue& v1 = find_value(doc, k1);
        const UniValue& v = !v1.isNull() ? v1 : (k2 ? find_value(doc, k2) : NullUniValue);
        if (!v.isArray() || v.empty()) {
            errOut = QObject::tr("GPU solution JSON is missing non-empty array '%1'.").arg(QString::fromLatin1(k1));
            return false;
        }
        for (size_t i = 0; i < v.size(); ++i) {
            if (!v[i].isNum()) {
                errOut = QObject::tr("GPU solution array '%1' must contain non-negative integers.").arg(QString::fromLatin1(k1));
                out.clear();
                return false;
            }
            const int idx = v[i].getInt<int>();
            if (idx < 0) {
                errOut = QObject::tr("GPU solution array '%1' contains negative index.").arg(QString::fromLatin1(k1));
                out.clear();
                return false;
            }
            out.push_back(idx);
        }
        return true;
    };

    if (!readU32Field("locktime", "nLockTime", locktimeOut, /*required=*/true, 0)) return false;
    if (!readU32Field("sequence", "qsb_sequence", sequenceOut, /*required=*/false, 0xfffffffeU)) return false;
    if (!readIndicesField("round1_indices", "r1", round1Out)) return false;
    if (!readIndicesField("round2_indices", "r2", round2Out)) return false;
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
        tr("<b>Quantum-Safe Bitcoin (QSB)</b> — Pre-generated HORS Addresses, Public Script/Grind Export, Funding, and Quantum-Safe Spending"),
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

    // 2. Create QSB Address & Public Script Export Group
    auto* addrGroup = new QGroupBox(tr("2. Create Quantum-Safe Address & Export Bare scriptPubKey (createqsbaddress)"), content);
    auto* addrLayout = new QFormLayout(addrGroup);

    m_configCombo = new QComboBox(addrGroup);
    m_configCombo->addItem(QStringLiteral("Config_A"));
    addrLayout->addRow(tr("QSB Config:"), m_configCombo);

    auto* createRow = new QHBoxLayout();
    m_createAddrBtn = new QPushButton(tr("Create QSB Address"), addrGroup);
    m_copyAddrBtn = new QPushButton(tr("Copy Address"), addrGroup);
    m_copyAddrBtn->setEnabled(false);
    m_copyScriptBtn = new QPushButton(tr("Copy Bare scriptPubKey"), addrGroup);
    m_copyScriptBtn->setEnabled(false);
    m_copyShareBundleBtn = new QPushButton(tr("Copy Public Share Bundle"), addrGroup);
    m_copyShareBundleBtn->setEnabled(false);
    m_saveShareBundleBtn = new QPushButton(tr("Save Share Bundle..."), addrGroup);
    m_saveShareBundleBtn->setEnabled(false);
    createRow->addWidget(m_createAddrBtn);
    createRow->addWidget(m_copyAddrBtn);
    createRow->addWidget(m_copyScriptBtn);
    createRow->addWidget(m_copyShareBundleBtn);
    createRow->addWidget(m_saveShareBundleBtn);
    createRow->addStretch();
    addrLayout->addRow(QString(), createRow);

    m_qsbAddrEdit = new QLineEdit(addrGroup);
    m_qsbAddrEdit->setReadOnly(true);
    m_qsbAddrEdit->setPlaceholderText(tr("Generated qs1 / qst1 / qsrt1 address appears here..."));
    addrLayout->addRow(tr("QSB Address:"), m_qsbAddrEdit);

    m_createAddrOutput = new QPlainTextEdit(addrGroup);
    m_createAddrOutput->setReadOnly(true);
    m_createAddrOutput->setMaximumHeight(95);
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
    m_inspectTxidBtn = new QPushButton(tr("Inspect TXID"), fundGroup);
    m_regFundingBtn = new QPushButton(tr("Register Funding Outpoint"), fundGroup);
    regRow->addWidget(m_regTxidEdit, 3);
    regRow->addWidget(new QLabel(tr("vout:"), fundGroup));
    regRow->addWidget(m_regVoutSpin);
    regRow->addWidget(m_inspectTxidBtn);
    regRow->addWidget(m_regFundingBtn);
    fundLayout->addRow(tr("External Funding:"), regRow);

    m_fundOutput = new QPlainTextEdit(fundGroup);
    m_fundOutput->setReadOnly(true);
    m_fundOutput->setMaximumHeight(90);
    fundLayout->addRow(tr("Result:"), m_fundOutput);
    mainLayout->addWidget(fundGroup);

    // 4. Export Public-Only GPU Grind Bundle & Build / Broadcast Quantum-Safe Spend Group
    auto* spendGroup = new QGroupBox(tr("4. Export GPU Grind Bundle (exportqsbgrind), Build & Broadcast Quantum-Safe Spend"), content);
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
    m_spendDestEdit->setPlaceholderText(tr("Destination address (classical, shielded pool custody, or pending QSB from Step 2)"));
    spendLayout->addRow(tr("Destination:"), m_spendDestEdit);

    auto* omniEncRow = new QHBoxLayout();
    m_omniPropSpin = new QSpinBox(spendGroup);
    m_omniPropSpin->setRange(1, 2147483647);
    m_omniPropSpin->setValue(1);
    m_omniAmountEdit = new QLineEdit(QStringLiteral("1.0"), spendGroup);
    m_omniAmountEdit->setPlaceholderText(tr("Token amount (e.g. 1.0)"));
    m_encodeOmniBtn = new QPushButton(tr("Encode Omni / Shielded Peg-in"), spendGroup);
    omniEncRow->addWidget(new QLabel(tr("Property ID:"), spendGroup));
    omniEncRow->addWidget(m_omniPropSpin);
    omniEncRow->addWidget(new QLabel(tr("Amount:"), spendGroup));
    omniEncRow->addWidget(m_omniAmountEdit, 1);
    omniEncRow->addWidget(m_encodeOmniBtn);
    spendLayout->addRow(tr("Omni/Shielded Helper:"), omniEncRow);

    m_omniPayloadEdit = new QLineEdit(spendGroup);
    m_omniPayloadEdit->setPlaceholderText(tr("Optional Omni Class C (6f6d6e69...) or 48-byte Shielded MSC1 anchor hex (<=80B; uses 2 helpers)"));
    spendLayout->addRow(tr("OP_RETURN Payload:"), m_omniPayloadEdit);

    auto* helperRow = new QHBoxLayout();
    m_helperTxidEdit = new QLineEdit(spendGroup);
    m_helperTxidEdit->setPlaceholderText(tr("Optional explicit helper 1 UTXO txid (auto-pinned by Export GPU Grind Bundle)"));
    m_helperVoutSpin = new QSpinBox(spendGroup);
    m_helperVoutSpin->setRange(0, 65535);
    helperRow->addWidget(m_helperTxidEdit, 3);
    helperRow->addWidget(new QLabel(tr("vout:"), spendGroup));
    helperRow->addWidget(m_helperVoutSpin);
    spendLayout->addRow(tr("Helper 1 UTXO (opt):"), helperRow);

    auto* helper2Row = new QHBoxLayout();
    m_helper2TxidEdit = new QLineEdit(spendGroup);
    m_helper2TxidEdit->setPlaceholderText(tr("Optional helper 2 UTXO txid (required for Omni/Shielded OP_RETURN; auto-pinned on export)"));
    m_helper2VoutSpin = new QSpinBox(spendGroup);
    m_helper2VoutSpin->setRange(0, 65535);
    helper2Row->addWidget(m_helper2TxidEdit, 3);
    helper2Row->addWidget(new QLabel(tr("vout:"), spendGroup));
    helper2Row->addWidget(m_helper2VoutSpin);
    spendLayout->addRow(tr("Helper 2 UTXO (opt):"), helper2Row);

    m_feeSatSpin = new QSpinBox(spendGroup);
    m_feeSatSpin->setRange(1000, 10000000);
    m_feeSatSpin->setSingleStep(1000);
    m_feeSatSpin->setValue(31000);
    m_feeSatSpin->setSuffix(QStringLiteral(" sat"));
    spendLayout->addRow(tr("Fee (satoshis):"), m_feeSatSpin);

    auto* grindBtnRow = new QHBoxLayout();
    m_exportGrindBtn = new QPushButton(tr("Export Public-Only GPU Grind Bundle"), spendGroup);
    m_copyGrindBtn = new QPushButton(tr("Copy Grind JSON"), spendGroup);
    m_copyGrindBtn->setEnabled(false);
    m_saveGrindBtn = new QPushButton(tr("Save grind_bundle.json..."), spendGroup);
    m_saveGrindBtn->setEnabled(false);
    m_loadSolutionBtn = new QPushButton(tr("Load GPU Solution JSON..."), spendGroup);
    grindBtnRow->addWidget(m_exportGrindBtn);
    grindBtnRow->addWidget(m_copyGrindBtn);
    grindBtnRow->addWidget(m_saveGrindBtn);
    grindBtnRow->addWidget(m_loadSolutionBtn);
    grindBtnRow->addStretch();
    spendLayout->addRow(tr("GPU Grind I/O:"), grindBtnRow);

    m_grindOutput = new QPlainTextEdit(spendGroup);
    m_grindOutput->setReadOnly(true);
    m_grindOutput->setMaximumHeight(95);
    m_grindOutput->setPlaceholderText(tr("Public-only GPU grind bundle summary (contains_preimages: false) appears here..."));
    spendLayout->addRow(tr("Grind Summary:"), m_grindOutput);

    m_spendLocktimeEdit = new QLineEdit(QStringLiteral("0"), spendGroup);
    m_spendLocktimeEdit->setPlaceholderText(tr("nLockTime from GPU pinning search (u32)"));
    spendLayout->addRow(tr("nLockTime:"), m_spendLocktimeEdit);

    m_spendSequenceEdit = new QLineEdit(QStringLiteral("4294967294"), spendGroup);
    m_spendSequenceEdit->setPlaceholderText(tr("nSequence from GPU pinning search (u32, default 4294967294 / 0xfffffffe)"));
    spendLayout->addRow(tr("nSequence:"), m_spendSequenceEdit);

    m_round1Edit = new QLineEdit(spendGroup);
    m_round1Edit->setPlaceholderText(tr("Comma-separated HORS indices for round 1 (e.g. 0, 5, 12, 19)"));
    spendLayout->addRow(tr("Round 1 Indices:"), m_round1Edit);

    m_round2Edit = new QLineEdit(spendGroup);
    m_round2Edit->setPlaceholderText(tr("Comma-separated HORS indices for round 2 (e.g. 3, 11, 27, 41)"));
    spendLayout->addRow(tr("Round 2 Indices:"), m_round2Edit);

    auto* spendBtnRow = new QHBoxLayout();
    m_createSpendBtn = new QPushButton(tr("Build Quantum-Safe Spend"), spendGroup);
    m_copySpendHexBtn = new QPushButton(tr("Copy Raw TX Hex"), spendGroup);
    m_copySpendHexBtn->setEnabled(false);
    m_testMempoolBtn = new QPushButton(tr("Test Mempool Accept"), spendGroup);
    m_testMempoolBtn->setEnabled(false);
    m_broadcastSpendBtn = new QPushButton(tr("Broadcast Spend TX"), spendGroup);
    m_broadcastSpendBtn->setEnabled(false);
    spendBtnRow->addWidget(m_createSpendBtn);
    spendBtnRow->addWidget(m_copySpendHexBtn);
    spendBtnRow->addWidget(m_testMempoolBtn);
    spendBtnRow->addWidget(m_broadcastSpendBtn);
    spendBtnRow->addStretch();
    spendLayout->addRow(QString(), spendBtnRow);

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
    connect(m_copyScriptBtn, &QPushButton::clicked, this, &QsbDialog::onCopyScriptClicked);
    connect(m_copyShareBundleBtn, &QPushButton::clicked, this, &QsbDialog::onCopyShareBundleClicked);
    connect(m_saveShareBundleBtn, &QPushButton::clicked, this, &QsbDialog::onSaveShareBundleClicked);
    connect(m_fundBtn, &QPushButton::clicked, this, &QsbDialog::onFundAddressClicked);
    connect(m_inspectTxidBtn, &QPushButton::clicked, this, &QsbDialog::onInspectTxidClicked);
    connect(m_regFundingBtn, &QPushButton::clicked, this, &QsbDialog::onRegisterFundingClicked);
    connect(m_encodeOmniBtn, &QPushButton::clicked, this, &QsbDialog::onEncodeOmniPayloadClicked);
    connect(m_exportGrindBtn, &QPushButton::clicked, this, &QsbDialog::onExportGrindClicked);
    connect(m_copyGrindBtn, &QPushButton::clicked, this, &QsbDialog::onCopyGrindClicked);
    connect(m_saveGrindBtn, &QPushButton::clicked, this, &QsbDialog::onSaveGrindClicked);
    connect(m_loadSolutionBtn, &QPushButton::clicked, this, &QsbDialog::onLoadSolutionJsonClicked);
    connect(m_createSpendBtn, &QPushButton::clicked, this, &QsbDialog::onCreateSpendClicked);
    connect(m_copySpendHexBtn, &QPushButton::clicked, this, &QsbDialog::onCopySpendHexClicked);
    connect(m_testMempoolBtn, &QPushButton::clicked, this, &QsbDialog::onTestMempoolAcceptClicked);
    connect(m_broadcastSpendBtn, &QPushButton::clicked, this, &QsbDialog::onBroadcastSpendClicked);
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
    if (!m_walletModel) {
        setStatus(tr("No wallet is currently loaded."), true);
        return;
    }
    WalletModel::UnlockContext ctx(m_walletModel->requestUnlock());
    if (!ctx.isValid()) {
        setStatus(tr("Wallet unlock cancelled."), true);
        return;
    }

    const QString cfg = m_configCombo->currentText();
    UniValue params(UniValue::VARR);
    params.push_back(cfg.toStdString());
    UniValue result;
    QString err;
    if (!runWalletRpc("createqsbaddress", params, result, err)) {
        setStatus(tr("createqsbaddress failed: %1").arg(err), true);
        return;
    }
    const UniValue& addrVal = find_value(result, "address");
    const UniValue& spkVal = find_value(result, "scriptPubKey");
    const UniValue& sizeVal = find_value(result, "script_size");

    const QString addr = addrVal.isStr() ? QString::fromStdString(addrVal.get_str()) : QString();
    const QString spkHex = spkVal.isStr() ? QString::fromStdString(spkVal.get_str()) : QString();
    const int scriptSize = sizeVal.isNum() ? sizeVal.getInt<int>() : (spkHex.size() / 2);

    m_lastCreatedAddress = addr;
    m_lastCreatedScriptHex = spkHex;
    m_lastCreatedConfig = cfg;
    m_lastCreatedScriptSize = scriptSize;

    m_qsbAddrEdit->setText(addr);
    const bool hasAddr = !addr.isEmpty();
    const bool hasScript = !spkHex.isEmpty();
    m_copyAddrBtn->setEnabled(hasAddr);
    m_copyScriptBtn->setEnabled(hasScript);
    m_copyShareBundleBtn->setEnabled(hasAddr && hasScript);
    m_saveShareBundleBtn->setEnabled(hasAddr && hasScript);
    if (hasAddr) {
        m_fundAddrEdit->setText(addr);
    }

    // Omit multi-KB scriptPubKey hex from summary display so the box stays readable;
    // full hex is cached in m_lastCreatedScriptHex for Copy/Save export buttons.
    UniValue summary(UniValue::VOBJ);
    for (const std::string& key : result.getKeys()) {
        if (key == "scriptPubKey") {
            summary.pushKV(key, "<full bare script ready — use Copy Bare scriptPubKey or Share Bundle buttons>");
        } else {
            summary.pushKV(key, result[key]);
        }
    }
    m_createAddrOutput->setPlainText(QString::fromStdString(summary.write(2)));
    setStatus(tr("Created QSB address %1 (%2-byte bare scriptPubKey ready to copy/export).")
                  .arg(addr)
                  .arg(scriptSize));
}

void QsbDialog::onCopyAddressClicked()
{
    const QString addr = m_qsbAddrEdit->text().trimmed();
    if (!addr.isEmpty()) {
        QApplication::clipboard()->setText(addr);
        setStatus(tr("QSB address copied to clipboard."));
    }
}

void QsbDialog::onCopyScriptClicked()
{
    if (m_lastCreatedScriptHex.isEmpty()) {
        setStatus(tr("No bare scriptPubKey available — create a QSB address first."), true);
        return;
    }
    QApplication::clipboard()->setText(m_lastCreatedScriptHex);
    setStatus(tr("Full bare scriptPubKey (%1 bytes) copied to clipboard (public only, zero preimages).")
                  .arg(m_lastCreatedScriptSize));
}

void QsbDialog::onCopyShareBundleClicked()
{
    if (m_lastCreatedAddress.isEmpty() || m_lastCreatedScriptHex.isEmpty()) {
        setStatus(tr("No QSB share bundle available — create a QSB address first."), true);
        return;
    }
    const QString bundleJson = buildPublicShareBundleJson(
        m_lastCreatedAddress, m_lastCreatedScriptHex, m_lastCreatedScriptSize, m_lastCreatedConfig);
    QApplication::clipboard()->setText(bundleJson);
    setStatus(tr("Public-only QSB share bundle JSON copied to clipboard (safe to send to a funding party)."));
}

void QsbDialog::onSaveShareBundleClicked()
{
    if (m_lastCreatedAddress.isEmpty() || m_lastCreatedScriptHex.isEmpty()) {
        setStatus(tr("No QSB share bundle available — create a QSB address first."), true);
        return;
    }
    const QString filename = QFileDialog::getSaveFileName(
        this,
        tr("Save Public QSB Share Bundle"),
        QStringLiteral("qsb_share_bundle.json"),
        tr("JSON Files (*.json);;All Files (*)"));
    if (filename.isEmpty()) return;

    const QString bundleJson = buildPublicShareBundleJson(
        m_lastCreatedAddress, m_lastCreatedScriptHex, m_lastCreatedScriptSize, m_lastCreatedConfig);
    QFile file(filename);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate | QIODevice::Text)) {
        setStatus(tr("Failed to save share bundle to %1: %2").arg(filename, file.errorString()), true);
        return;
    }
    const QByteArray payload = bundleJson.toUtf8();
    if (file.write(payload) != payload.size()) {
        setStatus(tr("Failed to write complete share bundle to %1.").arg(filename), true);
        return;
    }
    file.close();
    setStatus(tr("Saved public-only QSB share bundle to %1.").arg(filename));
}

void QsbDialog::onFundAddressClicked()
{
    if (!m_walletModel) {
        setStatus(tr("No wallet is currently loaded."), true);
        return;
    }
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

    WalletModel::UnlockContext ctx(m_walletModel->requestUnlock());
    if (!ctx.isValid()) {
        setStatus(tr("Wallet unlock cancelled."), true);
        return;
    }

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

void QsbDialog::onInspectTxidClicked()
{
    const QString txid = m_regTxidEdit->text().trimmed();
    if (txid.size() != 64) {
        setStatus(tr("Enter a 64-hex transaction ID to inspect."), true);
        return;
    }

    UniValue params(UniValue::VARR);
    params.push_back(txid.toStdString());
    params.push_back(true); // verbose decoded JSON

    UniValue result;
    QString err;
    if (!runWalletRpc("getrawtransaction", params, result, err)) {
        setStatus(tr("getrawtransaction failed: %1 (ensure -txindex=1 or tx is in wallet/mempool)").arg(err), true);
        return;
    }

    QStringList lines;
    const UniValue& confs = find_value(result, "confirmations");
    lines << tr("TXID: %1 (confirmations: %2)")
                 .arg(txid)
                 .arg(confs.isNum() ? QString::number(confs.getInt<int>()) : QStringLiteral("0 / mempool"));

    int qsbFound = 0;
    const UniValue& vouts = find_value(result, "vout");
    if (vouts.isArray()) {
        for (size_t i = 0; i < vouts.size(); ++i) {
            const UniValue& vo = vouts[i];
            const UniValue& spk = find_value(vo, "scriptPubKey");
            const UniValue& typeVal = find_value(spk, "type");
            const UniValue& addrVal = find_value(spk, "address");
            const UniValue& valVal = find_value(vo, "value");
            const UniValue& nVal = find_value(vo, "n");
            const int voutIdx = nVal.isNum() ? nVal.getInt<int>() : static_cast<int>(i);
            const QString typeStr = typeVal.isStr() ? QString::fromStdString(typeVal.get_str()) : QStringLiteral("unknown");
            const QString addrStr = addrVal.isStr() ? QString::fromStdString(addrVal.get_str()) : QString();
            const QString valStr = valVal.isNum() ? QString::fromStdString(valVal.getValStr()) : QStringLiteral("0");

            if (typeStr == QStringLiteral("qsb_bare")) {
                ++qsbFound;
                lines << tr("  vout %1: [QUANTUM-SAFE QSB] %2 BTC -> %3").arg(voutIdx).arg(valStr, addrStr);
                if (qsbFound == 1) {
                    m_regVoutSpin->setValue(voutIdx);
                    if (!addrStr.isEmpty()) {
                        m_fundAddrEdit->setText(addrStr);
                    }
                }
            } else {
                lines << tr("  vout %1: [%2] %3 BTC %4").arg(voutIdx).arg(typeStr, valStr, addrStr);
            }
        }
    }

    m_fundOutput->setPlainText(lines.join(QStringLiteral("\n")));
    if (qsbFound > 0) {
        setStatus(tr("Detected %1 bare QSB output(s) — auto-filled QSB address & vout for registration.").arg(qsbFound));
    } else {
        setStatus(tr("Inspected transaction %1 (no bare QSB outputs found).").arg(txid));
    }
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

void QsbDialog::onEncodeOmniPayloadClicked()
{
    const QString amtStr = m_omniAmountEdit->text().trimmed();
    if (amtStr.isEmpty()) {
        setStatus(tr("Enter a positive Omni token amount to encode."), true);
        return;
    }

    UniValue params(UniValue::VARR);
    params.push_back(m_omniPropSpin->value());
    params.push_back(amtStr.toStdString());

    UniValue result;
    QString err;
    if (!runWalletRpc("omni_createpayload_simplesend", params, result, err)) {
        setStatus(tr("omni_createpayload_simplesend failed: %1").arg(err), true);
        return;
    }
    if (!result.isStr()) {
        setStatus(tr("Unexpected response from omni_createpayload_simplesend."), true);
        return;
    }

    QString classCHex;
    if (!buildOmniClassCPayloadHex(QString::fromStdString(result.get_str()), classCHex, err)) {
        setStatus(err, true);
        return;
    }
    m_omniPayloadEdit->setText(classCHex);
    setStatus(tr("Encoded Omni Class C SimpleSend / Shielded Peg-in payload (%1 bytes). Set Destination to recipient or shielded pool custody address.")
                  .arg(classCHex.size() / 2));
}

void QsbDialog::onExportGrindClicked()
{
    const QString txid = m_spendTxidEdit->text().trimmed();
    const QString dest = m_spendDestEdit->text().trimmed();
    if (txid.size() != 64 || dest.isEmpty()) {
        setStatus(tr("Enter a valid 64-hex QSB funding txid and destination address to export a grind bundle."), true);
        return;
    }

    const QString omniHex = m_omniPayloadEdit->text().trimmed();
    QString payloadKind, payloadErr;
    if (!validateOpReturnPayloadHex(omniHex, payloadKind, payloadErr)) {
        setStatus(payloadErr, true);
        return;
    }

    const QString helperTxid = m_helperTxidEdit->text().trimmed();
    const QString helper2Txid = m_helper2TxidEdit->text().trimmed();
    if (!helperTxid.isEmpty() && helperTxid.size() != 64) {
        setStatus(tr("Helper 1 UTXO txid must be 64 hex characters (or left empty to auto-select)."), true);
        return;
    }
    if (!helper2Txid.isEmpty() && helper2Txid.size() != 64) {
        setStatus(tr("Helper 2 UTXO txid must be 64 hex characters (or left empty to auto-select)."), true);
        return;
    }

    UniValue params(UniValue::VARR);
    params.push_back(txid.toStdString());
    params.push_back(m_spendVoutSpin->value());
    params.push_back(dest.toStdString());
    params.push_back(omniHex.isEmpty() ? UniValue() : UniValue(omniHex.toStdString()));
    if (!helperTxid.isEmpty()) {
        params.push_back(helperTxid.toStdString());
        params.push_back(m_helperVoutSpin->value());
    } else {
        params.push_back(UniValue());
        params.push_back(UniValue());
    }
    params.push_back(static_cast<int64_t>(m_feeSatSpin->value()));
    if (!helper2Txid.isEmpty()) {
        params.push_back(helper2Txid.toStdString());
        params.push_back(m_helper2VoutSpin->value());
    }

    UniValue result;
    QString err;
    if (!runWalletRpc("exportqsbgrind", params, result, err)) {
        setStatus(tr("exportqsbgrind failed: %1").arg(err), true);
        return;
    }

    QString safetyErr;
    if (!validatePublicGrindBundle(result, safetyErr)) {
        m_lastGrindBundleJson.clear();
        m_copyGrindBtn->setEnabled(false);
        m_saveGrindBtn->setEnabled(false);
        setStatus(safetyErr, true);
        return;
    }

    // Pin the exact helper outpoints selected by exportqsbgrind so createqsbspend
    // builds the byte-identical transaction whose sighashes were ground.
    const UniValue& helperTxVal = find_value(result, "helper_txid");
    const UniValue& helperVoutVal = find_value(result, "helper_vout");
    if (helperTxVal.isStr()) {
        m_helperTxidEdit->setText(QString::fromStdString(helperTxVal.get_str()));
    }
    if (helperVoutVal.isNum()) {
        m_helperVoutSpin->setValue(helperVoutVal.getInt<int>());
    }
    const UniValue& helper2TxVal = find_value(result, "helper2_txid");
    const UniValue& helper2VoutVal = find_value(result, "helper2_vout");
    if (helper2TxVal.isStr()) {
        m_helper2TxidEdit->setText(QString::fromStdString(helper2TxVal.get_str()));
        if (helper2VoutVal.isNum()) {
            m_helper2VoutSpin->setValue(helper2VoutVal.getInt<int>());
        }
    } else {
        m_helper2TxidEdit->clear();
        m_helper2VoutSpin->setValue(0);
    }

    m_lastGrindBundleJson = QString::fromStdString(result.write(2));
    m_copyGrindBtn->setEnabled(true);
    m_saveGrindBtn->setEnabled(true);

    // Compact summary in the UI preview while keeping full bundle in m_lastGrindBundleJson
    UniValue summary(UniValue::VOBJ);
    summary.pushKV("contains_preimages", false);
    summary.pushKV("payload_type", payloadKind.toStdString());
    for (const char* key : {"funding_txid", "funding_vout", "helper_txid", "helper_vout",
                            "helper2_txid", "helper2_vout", "input_count", "vout_count",
                            "qsb_input_index", "omni_payload_hex",
                            "dest_address", "dest_is_qsb", "output_value_sat", "fee_sat",
                            "hash_mode", "pin_sig", "pin_scriptcode_sha256"}) {
        const UniValue& v = find_value(result, key);
        if (!v.isNull()) summary.pushKV(key, v);
    }
    summary.pushKV("full_bundle_bytes", static_cast<int>(m_lastGrindBundleJson.toUtf8().size()));
    m_grindOutput->setPlainText(QString::fromStdString(summary.write(2)));
    setStatus(tr("Exported public-only GPU grind bundle (%1; contains_preimages: false; helper UTXO(s) pinned).").arg(payloadKind));
}

void QsbDialog::onCopyGrindClicked()
{
    if (m_lastGrindBundleJson.isEmpty()) {
        setStatus(tr("No GPU grind bundle exported yet."), true);
        return;
    }
    QApplication::clipboard()->setText(m_lastGrindBundleJson);
    setStatus(tr("Public-only GPU grind bundle JSON copied to clipboard (zero secret preimages)."));
}

void QsbDialog::onSaveGrindClicked()
{
    if (m_lastGrindBundleJson.isEmpty()) {
        setStatus(tr("No GPU grind bundle exported yet."), true);
        return;
    }
    const QString filename = QFileDialog::getSaveFileName(
        this,
        tr("Save Public-Only GPU Grind Bundle"),
        QStringLiteral("grind_bundle.json"),
        tr("JSON Files (*.json);;All Files (*)"));
    if (filename.isEmpty()) return;

    QFile file(filename);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate | QIODevice::Text)) {
        setStatus(tr("Failed to save grind bundle to %1: %2").arg(filename, file.errorString()), true);
        return;
    }
    const QByteArray payload = m_lastGrindBundleJson.toUtf8();
    if (file.write(payload) != payload.size()) {
        setStatus(tr("Failed to write complete grind bundle to %1.").arg(filename), true);
        return;
    }
    file.close();
    setStatus(tr("Saved public-only GPU grind bundle to %1 (safe to transfer to GPU machine).").arg(filename));
}

void QsbDialog::onLoadSolutionJsonClicked()
{
    const QString filename = QFileDialog::getOpenFileName(
        this,
        tr("Load GPU Grind Solution JSON"),
        QString(),
        tr("JSON Files (*.json);;All Files (*)"));
    if (filename.isEmpty()) return;

    QFile file(filename);
    if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
        setStatus(tr("Failed to open solution file %1: %2").arg(filename, file.errorString()), true);
        return;
    }
    const QString contents = QString::fromUtf8(file.read(1024 * 1024));
    file.close();

    quint32 locktime = 0;
    quint32 sequence = 0xfffffffeU;
    std::vector<int> r1, r2;
    QString parseErr;
    if (!parseGpuSolutionJson(contents, locktime, sequence, r1, r2, parseErr)) {
        setStatus(parseErr, true);
        return;
    }

    auto joinIndices = [](const std::vector<int>& idxs) {
        QStringList parts;
        for (int v : idxs) parts << QString::number(v);
        return parts.join(QStringLiteral(", "));
    };

    m_spendLocktimeEdit->setText(QString::number(locktime));
    m_spendSequenceEdit->setText(QString::number(sequence));
    m_round1Edit->setText(joinIndices(r1));
    m_round2Edit->setText(joinIndices(r2));
    setStatus(tr("Loaded GPU solution JSON (nLockTime=%1, nSequence=%2, R1=%3 indices, R2=%4 indices).")
                  .arg(locktime)
                  .arg(sequence)
                  .arg(r1.size())
                  .arg(r2.size()));
}

void QsbDialog::onCreateSpendClicked()
{
    if (!m_walletModel) {
        setStatus(tr("No wallet is currently loaded."), true);
        return;
    }
    const QString txid = m_spendTxidEdit->text().trimmed();
    const QString dest = m_spendDestEdit->text().trimmed();
    bool okLock = false;
    const quint32 locktime = m_spendLocktimeEdit->text().trimmed().toUInt(&okLock);
    bool okSeq = false;
    const quint32 sequence = m_spendSequenceEdit->text().trimmed().toUInt(&okSeq);
    std::vector<int> r1, r2;
    if (txid.size() != 64 || dest.isEmpty() || !okLock || !okSeq) {
        setStatus(tr("Enter a valid 64-hex QSB txid, destination address, u32 nLockTime, and u32 nSequence."), true);
        return;
    }
    if (!parseIndicesList(m_round1Edit->text(), r1) || !parseIndicesList(m_round2Edit->text(), r2)) {
        setStatus(tr("Enter valid comma-separated non-negative integer HORS indices for both Round 1 and Round 2."), true);
        return;
    }

    const QString omniHex = m_omniPayloadEdit->text().trimmed();
    QString payloadKind, payloadErr;
    if (!validateOpReturnPayloadHex(omniHex, payloadKind, payloadErr)) {
        setStatus(payloadErr, true);
        return;
    }

    const QString helperTxid = m_helperTxidEdit->text().trimmed();
    const QString helper2Txid = m_helper2TxidEdit->text().trimmed();
    if (!helperTxid.isEmpty() && helperTxid.size() != 64) {
        setStatus(tr("Helper 1 UTXO txid must be 64 hex characters (or left empty to auto-select)."), true);
        return;
    }
    if (!helper2Txid.isEmpty() && helper2Txid.size() != 64) {
        setStatus(tr("Helper 2 UTXO txid must be 64 hex characters (or left empty to auto-select)."), true);
        return;
    }

    WalletModel::UnlockContext ctx(m_walletModel->requestUnlock());
    if (!ctx.isValid()) {
        setStatus(tr("Wallet unlock cancelled."), true);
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
    params.push_back(omniHex.isEmpty() ? UniValue() : UniValue(omniHex.toStdString()));
    if (!helperTxid.isEmpty()) {
        params.push_back(helperTxid.toStdString());
        params.push_back(m_helperVoutSpin->value());
    } else {
        params.push_back(UniValue());
        params.push_back(UniValue());
    }
    params.push_back(static_cast<int64_t>(sequence));
    params.push_back(false); // allow_reuse
    params.push_back(false); // allow_unsolved_template
    params.push_back(static_cast<int64_t>(m_feeSatSpin->value()));
    if (!helper2Txid.isEmpty()) {
        params.push_back(helper2Txid.toStdString());
        params.push_back(m_helper2VoutSpin->value());
    }

    UniValue result;
    QString err;
    if (!runWalletRpc("createqsbspend", params, result, err)) {
        setStatus(tr("createqsbspend failed: %1").arg(err), true);
        return;
    }

    const UniValue& rawTxVal = find_value(result, "rawtx");
    const UniValue& txidVal = find_value(result, "txid");
    const UniValue& destIsQsbVal = find_value(result, "dest_is_qsb");
    const UniValue& destQsbVoutVal = find_value(result, "dest_qsb_vout");

    m_lastSpendRawTx = rawTxVal.isStr() ? QString::fromStdString(rawTxVal.get_str()) : QString();
    m_lastSpendTxid = txidVal.isStr() ? QString::fromStdString(txidVal.get_str()) : QString();
    m_lastSpendDestAddr = dest;
    m_lastSpendDestIsQsb = destIsQsbVal.isBool() && destIsQsbVal.get_bool();
    m_lastSpendDestQsbVout = destQsbVoutVal.isNum() ? destQsbVoutVal.getInt<int>() : 0;

    const bool hasRawTx = !m_lastSpendRawTx.isEmpty();
    m_copySpendHexBtn->setEnabled(hasRawTx);
    m_testMempoolBtn->setEnabled(hasRawTx);
    m_broadcastSpendBtn->setEnabled(hasRawTx);

    m_spendOutput->setPlainText(QString::fromStdString(result.write(2)));
    setStatus(tr("Quantum-safe spend built (%1). Click Test Mempool Accept before broadcasting.").arg(payloadKind));
}

void QsbDialog::onCopySpendHexClicked()
{
    if (m_lastSpendRawTx.isEmpty()) {
        setStatus(tr("No signed spend transaction hex available yet."), true);
        return;
    }
    QApplication::clipboard()->setText(m_lastSpendRawTx);
    setStatus(tr("Signed quantum-safe spend rawtx hex copied to clipboard."));
}

void QsbDialog::onTestMempoolAcceptClicked()
{
    if (m_lastSpendRawTx.isEmpty()) {
        setStatus(tr("Build a quantum-safe spend first."), true);
        return;
    }

    UniValue rawTxArr(UniValue::VARR);
    rawTxArr.push_back(m_lastSpendRawTx.toStdString());
    UniValue params(UniValue::VARR);
    params.push_back(rawTxArr);

    UniValue result;
    QString err;
    if (!runWalletRpc("testmempoolaccept", params, result, err)) {
        setStatus(tr("testmempoolaccept failed: %1").arg(err), true);
        return;
    }

    m_spendOutput->setPlainText(QString::fromStdString(result.write(2)));
    if (result.isArray() && !result.empty() && result[0].isObject()) {
        const UniValue& allowed = find_value(result[0], "allowed");
        if (allowed.isBool() && allowed.get_bool()) {
            setStatus(tr("Mempool accept check PASSED — transaction is valid and ready to broadcast."));
            return;
        }
        const UniValue& reason = find_value(result[0], "reject-reason");
        setStatus(tr("Mempool accept check REJECTED: %1")
                      .arg(reason.isStr() ? QString::fromStdString(reason.get_str()) : tr("unknown reason")),
                  true);
        return;
    }
    setStatus(tr("testmempoolaccept completed."));
}

void QsbDialog::onBroadcastSpendClicked()
{
    if (m_lastSpendRawTx.isEmpty()) {
        setStatus(tr("Build a quantum-safe spend first."), true);
        return;
    }

    const QString detail = m_lastSpendDestIsQsb
        ? tr("Destination (QSB-to-QSB rotation): %1 (vout %2)").arg(m_lastSpendDestAddr).arg(m_lastSpendDestQsbVout)
        : tr("Destination: %1").arg(m_lastSpendDestAddr);

    const auto confirm = QMessageBox::question(
        this,
        tr("Broadcast Quantum-Safe Spend"),
        tr("Broadcast signed QSB spend transaction?\n\nTXID: %1\n%2\n\nThis transmits the transaction to the Bitcoin/Mastercoin network. Continue?")
            .arg(m_lastSpendTxid, detail),
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);
    if (confirm != QMessageBox::Yes) return;

    UniValue params(UniValue::VARR);
    params.push_back(m_lastSpendRawTx.toStdString());

    UniValue result;
    QString err;
    if (!runWalletRpc("sendrawtransaction", params, result, err)) {
        setStatus(tr("sendrawtransaction failed: %1").arg(err), true);
        return;
    }

    const QString broadcastTxid = result.isStr() ? QString::fromStdString(result.get_str()) : m_lastSpendTxid;
    m_spendOutput->setPlainText(tr("Broadcast TXID: %1").arg(broadcastTxid));
    setStatus(tr("Quantum-safe spend broadcast successfully: %1").arg(broadcastTxid));

    if (m_lastSpendDestIsQsb && !m_lastSpendDestAddr.isEmpty() && broadcastTxid.size() == 64) {
        const auto regConfirm = QMessageBox::question(
            this,
            tr("Register Rotated QSB UTXO"),
            tr("Your spend paid a pending QSB address (%1) at vout %2.\n\n"
               "Register %3:%2 in your wallet now so you can spend it later?")
                .arg(m_lastSpendDestAddr)
                .arg(m_lastSpendDestQsbVout)
                .arg(broadcastTxid),
            QMessageBox::Yes | QMessageBox::No,
            QMessageBox::Yes);
        if (regConfirm == QMessageBox::Yes) {
            UniValue regParams(UniValue::VARR);
            regParams.push_back(m_lastSpendDestAddr.toStdString());
            regParams.push_back(broadcastTxid.toStdString());
            regParams.push_back(m_lastSpendDestQsbVout);
            UniValue regRes;
            QString regErr;
            if (runWalletRpc("registerqsbfunding", regParams, regRes, regErr)) {
                m_spendTxidEdit->setText(broadcastTxid);
                m_spendVoutSpin->setValue(m_lastSpendDestQsbVout);
                m_fundOutput->setPlainText(QString::fromStdString(regRes.write(2)));
                setStatus(tr("Broadcast %1 and registered rotated QSB UTXO %1:%2.")
                              .arg(broadcastTxid)
                              .arg(m_lastSpendDestQsbVout));
            } else {
                setStatus(tr("Broadcast succeeded (%1), but auto-registration failed: %2").arg(broadcastTxid, regErr), true);
            }
        }
    }
}
