// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/qsbdialog.h>

#include <chainparams.h>
#include <core_io.h>
#include <interfaces/node.h>
#include <omnicore/omnicore.h>
#include <omnicore/rules.h>
#include <omnicore/utilsbitcoin.h>
#include <omnicore/validationinterface.h>
#include <qt/bitcoinunits.h>
#include <qt/guiutil.h>
#include <qt/walletmodel.h>
#include <univalue.h>

#include <QApplication>
#include <QClipboard>
#include <QComboBox>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QSaveFile>
#include <QScrollArea>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QTimer>
#include <QUrl>
#include <QVBoxLayout>

#include <algorithm>
#include <cctype>
#include <charconv>
#include <limits>
#include <map>
#include <set>

namespace {

constexpr size_t MAX_HORS_INDICES_PER_ROUND = 64;
constexpr int MAX_HORS_INDEX_VALUE = 10000;
constexpr qint64 MAX_SOLUTION_FILE_BYTES = 64 * 1024;
constexpr int MAX_INSPECT_DISPLAY_VOUTS = 50;
constexpr int SPEND_CLIPBOARD_CLEAR_MS = 60 * 1000;

bool isValidEvenHex(const std::string& s, bool allowEmpty = false)
{
    if (s.empty()) return allowEmpty;
    if ((s.size() % 2) != 0) return false;
    return std::all_of(s.begin(), s.end(), [](unsigned char c) {
        return std::isxdigit(c) != 0;
    });
}

bool parseStrictUint64FromUniValue(const UniValue& v, uint64_t& out)
{
    if (!v.isNum()) return false;
    const std::string raw = v.getValStr();
    if (raw.empty()) return false;
    // Reject signs, whitespace, decimals (1.5), and scientific notation (1e5).
    for (unsigned char c : raw) {
        if (!std::isdigit(c)) return false;
    }
    uint64_t parsed = 0;
    const auto [ptr, ec] = std::from_chars(raw.data(), raw.data() + raw.size(), parsed);
    if (ec != std::errc{} || ptr != raw.data() + raw.size()) {
        return false;
    }
    out = parsed;
    return true;
}

int safeUniInt(const UniValue& v, int fallback = 0)
{
    uint64_t parsed = 0;
    if (!parseStrictUint64FromUniValue(v, parsed) ||
        parsed > static_cast<uint64_t>(std::numeric_limits<int>::max())) {
        return fallback;
    }
    return static_cast<int>(parsed);
}

bool saveSecureJsonFile(const QString& filename, const QByteArray& payload, QString& errOut)
{
    QSaveFile file(filename);
    if (!file.open(QIODevice::WriteOnly)) {
        errOut = file.errorString();
        return false;
    }
    // Restrict file permissions to owner read/write (0600) before committing.
    file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
    if (file.write(payload) != payload.size()) {
        errOut = file.errorString();
        file.cancelWriting();
        return false;
    }
    if (!file.commit()) {
        errOut = file.errorString();
        return false;
    }
    QFile::setPermissions(filename, QFileDevice::ReadOwner | QFileDevice::WriteOwner);
    return true;
}

} // namespace

bool QsbDialog::parseIndicesList(const QString& text, std::vector<int>& out)
{
    out.clear();
    const QString trimmed = text.trimmed();
    if (trimmed.isEmpty()) return false;

    const QStringList parts = trimmed.split(QRegularExpression(QStringLiteral("[,\\s]+")), Qt::SkipEmptyParts);
    if (parts.isEmpty() || static_cast<size_t>(parts.size()) > MAX_HORS_INDICES_PER_ROUND) return false;

    std::vector<int> parsed;
    parsed.reserve(parts.size());
    for (const QString& part : parts) {
        bool ok = false;
        const int idx = part.toInt(&ok, 10);
        if (!ok || idx < 0 || idx > MAX_HORS_INDEX_VALUE) {
            return false;
        }
        parsed.push_back(idx);
    }
    out = std::move(parsed);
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

bool QsbDialog::validatePublicGrindBundle(const UniValue& bundle, QString& errOut)
{
    if (!bundle.isObject()) {
        errOut = QObject::tr("Grind bundle is not a JSON object.");
        return false;
    }

    // Strict top-level schema allowlist matching exportqsbgrind in qsb_rpc.cpp.
    // Any unknown or duplicate key is rejected fail-closed so no secret HORS
    // preimage or private wallet field can ever slip through, while permitting
    // public serialized-input fields txin0_preimage_hex / helpers_preimage_hex.
    static const std::map<std::string, UniValue::VType> allowed_schema = {
        {"funding_txid", UniValue::VSTR},
        {"funding_vout", UniValue::VNUM},
        {"funding_value_sat", UniValue::VNUM},
        {"helper_txid", UniValue::VSTR},
        {"helper_vout", UniValue::VNUM},
        {"helper_value_sat", UniValue::VNUM},
        {"helper_sequence", UniValue::VNUM},
        {"helper2_txid", UniValue::VSTR},
        {"helper2_vout", UniValue::VNUM},
        {"helper2_value_sat", UniValue::VNUM},
        {"helper2_sequence", UniValue::VNUM},
        {"dest_address", UniValue::VSTR},
        {"dest_is_qsb", UniValue::VBOOL},
        {"dest_is_own_qsb", UniValue::VBOOL},
        {"dest_payment_code", UniValue::VSTR},
        {"dest_script_hex", UniValue::VSTR},
        {"omni_payload_hex", UniValue::VSTR},
        {"output_value_sat", UniValue::VNUM},
        {"fee_sat", UniValue::VNUM},
        {"tx_version", UniValue::VNUM},
        {"input_count", UniValue::VNUM},
        {"vout_count", UniValue::VNUM},
        {"qsb_input_index", UniValue::VNUM},
        {"hash_mode", UniValue::VSTR},
        {"n", UniValue::VNUM},
        {"t1_signed", UniValue::VNUM},
        {"t1_bonus", UniValue::VNUM},
        {"t2_signed", UniValue::VNUM},
        {"t2_bonus", UniValue::VNUM},
        {"full_script_hex", UniValue::VSTR},
        {"pin_sig", UniValue::VSTR},
        {"sig_r1", UniValue::VSTR},
        {"sig_r2", UniValue::VSTR},
        {"pin_scriptcode_sha256", UniValue::VSTR},
        {"round1_dummy_sigs", UniValue::VARR},
        {"round2_dummy_sigs", UniValue::VARR},
        {"txin0_preimage_hex", UniValue::VSTR},
        {"helpers_preimage_hex", UniValue::VSTR},
        {"txin1_prefix_hex", UniValue::VSTR},
        {"qsb_outpoint_prefix_hex", UniValue::VSTR},
        {"serialized_output_hex", UniValue::VSTR},
        {"serialized_outputs_hex", UniValue::VSTR},
        {"pin_prefix_hex", UniValue::VSTR},
        {"contains_preimages", UniValue::VBOOL},
    };

    const std::vector<std::string>& keys = bundle.getKeys();
    const std::vector<UniValue>& vals = bundle.getValues();
    if (keys.size() != vals.size()) {
        errOut = QObject::tr("Grind bundle JSON structure is malformed.");
        return false;
    }

    std::map<std::string, size_t> key_index;
    for (size_t i = 0; i < keys.size(); ++i) {
        const std::string& key = keys[i];
        const UniValue& val = vals[i];
        if (!key_index.emplace(key, i).second) {
            errOut = QObject::tr("Refusing to export grind bundle: duplicate key '%1'.")
                         .arg(QString::fromStdString(key));
            return false;
        }
        const auto it = allowed_schema.find(key);
        if (it == allowed_schema.end()) {
            errOut = QObject::tr("Refusing to export grind bundle: unexpected field '%1'.")
                         .arg(QString::fromStdString(key));
            return false;
        }
        if (val.getType() != it->second) {
            errOut = QObject::tr("Refusing to export grind bundle: field '%1' has invalid JSON type.")
                         .arg(QString::fromStdString(key));
            return false;
        }
    }

    auto getRequired = [&](const char* name) -> const UniValue* {
        const auto it = key_index.find(name);
        return it == key_index.end() ? nullptr : &vals[it->second];
    };

    const UniValue* containsPreimages = getRequired("contains_preimages");
    if (!containsPreimages || containsPreimages->get_bool()) {
        errOut = QObject::tr("Refusing to export grind bundle: contains_preimages must be explicitly false.");
        return false;
    }

    for (const char* hexKey : {"full_script_hex", "pin_sig", "sig_r1", "sig_r2", "pin_prefix_hex"}) {
        const UniValue* v = getRequired(hexKey);
        if (!v || !isValidEvenHex(v->get_str(), /*allowEmpty=*/false)) {
            errOut = QObject::tr("Grind bundle is missing or has malformed hex field '%1'.")
                         .arg(QString::fromLatin1(hexKey));
            return false;
        }
    }

    const UniValue* r1Dummies = getRequired("round1_dummy_sigs");
    const UniValue* r2Dummies = getRequired("round2_dummy_sigs");
    if (!r1Dummies || !r2Dummies || r1Dummies->empty() || r2Dummies->empty()) {
        errOut = QObject::tr("Grind bundle is missing non-empty round1_dummy_sigs or round2_dummy_sigs.");
        return false;
    }

    std::set<std::string> seen_dummies;
    auto checkDummyArray = [&](const UniValue& arr, const char* name) -> bool {
        for (size_t i = 0; i < arr.size(); ++i) {
            if (!arr[i].isStr() || !isValidEvenHex(arr[i].get_str(), /*allowEmpty=*/false)) {
                errOut = QObject::tr("Grind bundle '%1' contains non-hex entry.").arg(QString::fromLatin1(name));
                return false;
            }
            std::string lower = arr[i].get_str();
            std::transform(lower.begin(), lower.end(), lower.begin(),
                           [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            if (!seen_dummies.insert(lower).second) {
                errOut = QObject::tr("Refusing to export grind bundle: duplicate dummy_sig across rounds breaks FindAndDelete uniqueness.");
                return false;
            }
        }
        return true;
    };
    if (!checkDummyArray(*r1Dummies, "round1_dummy_sigs") ||
        !checkDummyArray(*r2Dummies, "round2_dummy_sigs")) {
        return false;
    }

    return true;
}

bool QsbDialog::buildShieldedMsc1AnchorHex(const QString& poolTagHex,
                                           quint32 epoch,
                                           const QString& stateRootHex,
                                           QString& anchorHexOut,
                                           QString& errOut)
{
    static const QRegularExpression hexRe(QStringLiteral("^[0-9a-f]+$"));
    const QString tag = poolTagHex.trimmed().toLower();
    const QString root = stateRootHex.trimmed().toLower();

    if (tag.size() != 16 || !hexRe.match(tag).hasMatch()) {
        errOut = QObject::tr("Shielded pool tag must be exactly 16 hex characters (8 bytes).");
        return false;
    }
    if (root.size() != 64 || !hexRe.match(root).hasMatch()) {
        errOut = QObject::tr("Shielded state root must be exactly 64 hex characters (32 bytes).");
        return false;
    }

    const QString epochHex = QStringLiteral("%1").arg(epoch, 8, 16, QLatin1Char('0')).toLower();
    // "MSC1" (4B) || poolTag (8B) || epoch_be (4B) || stateRoot (32B) = 48 bytes (96 hex chars)
    anchorHexOut = QStringLiteral("4d534331") + tag + epochHex + root;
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
        if (nBytes < 8) {
            errOut = QObject::tr("Omni Class C ('omni') OP_RETURN payload is truncated (%1 bytes; minimum 8 bytes).").arg(nBytes);
            return false;
        }
        const bool qsbClassCActive = HasChainParams() &&
            mastercore::ConsensusParams().QSB_BLOCK != mastercore::NEVER_ACTIVATED_BLOCK &&
            (mastercore::ConsensusParams().QSB_BLOCK <= 0 ||
             (::omniValidationInterface &&
              mastercore::GetHeight() >= mastercore::ConsensusParams().QSB_BLOCK));
        if (!qsbClassCActive) {
            errOut = QObject::tr(
                "Omni Class C ('omni' / 6f6d6e69) payloads are rejected on QSB spends while "
                "QSB_BLOCK is inactive (NEVER_ACTIVATED_BLOCK on mainnet): Omni v0.12.0.1 "
                "attributes Class C sender to vin[0] (the classical helper), not the QSB input.");
            return false;
        }
        kindOut = QObject::tr("Omni Class C Mastercoin payload (%1 bytes, QSB sender rule active)").arg(nBytes);
        return true;
    }
    if (cleaned.startsWith(QStringLiteral("4d534331")) && nBytes == 48) {
        kindOut = QObject::tr("Shielded Pool MSC1 checkpoint anchor (48 bytes)");
    } else {
        kindOut = QObject::tr("Custom non-Omni OP_RETURN payload (%1 bytes)").arg(nBytes);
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

    const std::vector<std::string>& keys = doc.getKeys();
    const std::vector<UniValue>& vals = doc.getValues();
    if (keys.size() != vals.size()) {
        errOut = QObject::tr("GPU solution JSON structure is malformed.");
        return false;
    }

    std::map<std::string, size_t> key_index;
    for (size_t i = 0; i < keys.size(); ++i) {
        if (!key_index.emplace(keys[i], i).second) {
            errOut = QObject::tr("GPU solution JSON contains duplicate key '%1'.")
                         .arg(QString::fromStdString(keys[i]));
            return false;
        }
    }

    auto resolveAlias = [&](const char* k1, const char* k2, const UniValue*& valOut) -> bool {
        const auto it1 = key_index.find(k1);
        const auto it2 = k2 ? key_index.find(k2) : key_index.end();
        const bool has1 = (it1 != key_index.end());
        const bool has2 = (it2 != key_index.end());
        if (has1 && has2) {
            errOut = QObject::tr("GPU solution JSON specifies conflicting aliases '%1' and '%2'.")
                         .arg(QString::fromLatin1(k1), QString::fromLatin1(k2));
            return false;
        }
        if (has1) {
            if (vals[it1->second].isNull()) {
                errOut = QObject::tr("GPU solution field '%1' must not be null.").arg(QString::fromLatin1(k1));
                return false;
            }
            valOut = &vals[it1->second];
            return true;
        }
        if (has2) {
            if (vals[it2->second].isNull()) {
                errOut = QObject::tr("GPU solution field '%1' must not be null.").arg(QString::fromLatin1(k2));
                return false;
            }
            valOut = &vals[it2->second];
            return true;
        }
        valOut = nullptr;
        return true;
    };

    auto readU32Field = [&](const char* k1, const char* k2, quint32& out, bool required, quint32 defVal) -> bool {
        const UniValue* v = nullptr;
        if (!resolveAlias(k1, k2, v)) return false;
        if (!v) {
            if (required) {
                errOut = QObject::tr("GPU solution JSON is missing required field '%1'.").arg(QString::fromLatin1(k1));
                return false;
            }
            out = defVal;
            return true;
        }
        uint64_t parsed = 0;
        if (!parseStrictUint64FromUniValue(*v, parsed)) {
            errOut = QObject::tr("GPU solution field '%1' must be an unsigned integer.").arg(QString::fromLatin1(k1));
            return false;
        }
        if (parsed > 0xffffffffULL) {
            errOut = QObject::tr("GPU solution field '%1' is out of uint32 range.").arg(QString::fromLatin1(k1));
            return false;
        }
        out = static_cast<quint32>(parsed);
        return true;
    };

    auto readIndicesField = [&](const char* k1, const char* k2, std::vector<int>& out) -> bool {
        out.clear();
        const UniValue* v = nullptr;
        if (!resolveAlias(k1, k2, v)) return false;
        if (!v || !v->isArray() || v->empty()) {
            errOut = QObject::tr("GPU solution JSON is missing non-empty array '%1'.").arg(QString::fromLatin1(k1));
            return false;
        }
        if (v->size() > MAX_HORS_INDICES_PER_ROUND) {
            errOut = QObject::tr("GPU solution array '%1' exceeds maximum length (%2).")
                         .arg(QString::fromLatin1(k1))
                         .arg(static_cast<int>(MAX_HORS_INDICES_PER_ROUND));
            return false;
        }
        std::vector<int> parsed;
        parsed.reserve(v->size());
        for (size_t i = 0; i < v->size(); ++i) {
            uint64_t idx = 0;
            if (!parseStrictUint64FromUniValue((*v)[i], idx) || idx > static_cast<uint64_t>(MAX_HORS_INDEX_VALUE)) {
                errOut = QObject::tr("GPU solution array '%1' must contain integers in [0, %2].")
                             .arg(QString::fromLatin1(k1))
                             .arg(MAX_HORS_INDEX_VALUE);
                return false;
            }
            parsed.push_back(static_cast<int>(idx));
        }
        out = std::move(parsed);
        return true;
    };

    quint32 locktimeTmp = 0;
    quint32 sequenceTmp = 0xfffffffeU;
    std::vector<int> r1Tmp, r2Tmp;

    if (!readU32Field("locktime", "nLockTime", locktimeTmp, /*required=*/true, 0)) return false;
    if (!readU32Field("sequence", "qsb_sequence", sequenceTmp, /*required=*/false, 0xfffffffeU)) return false;
    if (!readIndicesField("round1_indices", "r1", r1Tmp)) return false;
    if (!readIndicesField("round2_indices", "r2", r2Tmp)) return false;

    locktimeOut = locktimeTmp;
    sequenceOut = sequenceTmp;
    round1Out = std::move(r1Tmp);
    round2Out = std::move(r2Tmp);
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

    // 2. Create QSB Address & Public Payment Code Export Group
    auto* addrGroup = new QGroupBox(tr("2. Create Quantum-Safe Address & Payment Code (createqsbaddress)"), content);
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
    m_copyShareBundleBtn = new QPushButton(tr("Copy QSB Payment Code (qsb1...)"), addrGroup);
    m_copyShareBundleBtn->setEnabled(false);
    m_saveShareBundleBtn = new QPushButton(tr("Save Payment Code..."), addrGroup);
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
    m_fundAddrEdit->setPlaceholderText(tr("Own qs1/qst1... address OR recipient's qsb1/qsbt1... payment code (no JSON)"));
    fundLayout->addRow(tr("QSB Address / Code:"), m_fundAddrEdit);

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
    m_spendDestEdit->setPlaceholderText(tr("Destination: classical address, own pending qst1..., OR recipient's qsb1/qsbt1... payment code"));
    spendLayout->addRow(tr("Destination:"), m_spendDestEdit);

    auto* anchorEncRow = new QHBoxLayout();
    m_shieldedPoolTagEdit = new QLineEdit(spendGroup);
    m_shieldedPoolTagEdit->setPlaceholderText(tr("Pool tag (16-hex / 8B)"));
    m_shieldedPoolTagEdit->setMaxLength(16);
    m_shieldedEpochSpin = new QSpinBox(spendGroup);
    m_shieldedEpochSpin->setRange(0, 2147483647);
    m_shieldedStateRootEdit = new QLineEdit(spendGroup);
    m_shieldedStateRootEdit->setPlaceholderText(tr("Shielded state root (64-hex / 32B)"));
    m_shieldedStateRootEdit->setMaxLength(64);
    m_encodeShieldedAnchorBtn = new QPushButton(tr("Encode Shielded MSC1 Anchor"), spendGroup);
    anchorEncRow->addWidget(new QLabel(tr("Tag:"), spendGroup));
    anchorEncRow->addWidget(m_shieldedPoolTagEdit, 1);
    anchorEncRow->addWidget(new QLabel(tr("Epoch:"), spendGroup));
    anchorEncRow->addWidget(m_shieldedEpochSpin);
    anchorEncRow->addWidget(new QLabel(tr("Root:"), spendGroup));
    anchorEncRow->addWidget(m_shieldedStateRootEdit, 2);
    anchorEncRow->addWidget(m_encodeShieldedAnchorBtn);
    spendLayout->addRow(tr("Shielded Anchor:"), anchorEncRow);

    m_omniPayloadEdit = new QLineEdit(spendGroup);
    m_omniPayloadEdit->setPlaceholderText(tr("Optional 48-byte Shielded MSC1 checkpoint anchor (4d534331...) or non-Omni OP_RETURN hex (<=80B; uses 2 helpers)"));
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
    m_helper2TxidEdit->setPlaceholderText(tr("Optional helper 2 UTXO txid (used only when OP_RETURN payload is set; auto-pinned on export)"));
    m_helper2TxidEdit->setEnabled(false);
    m_helper2VoutSpin = new QSpinBox(spendGroup);
    m_helper2VoutSpin->setRange(0, 65535);
    m_helper2VoutSpin->setEnabled(false);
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
    m_spendLocktimeEdit->setPlaceholderText(tr("nLockTime from GPU pinning search (u32 decimal or 0x hex)"));
    spendLayout->addRow(tr("nLockTime:"), m_spendLocktimeEdit);

    m_spendSequenceEdit = new QLineEdit(QStringLiteral("4294967294"), spendGroup);
    m_spendSequenceEdit->setPlaceholderText(tr("nSequence from GPU pinning search (u32 decimal or 0x hex, default 0xfffffffe)"));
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
    m_spendOutput->setPlaceholderText(tr("Signed quantum-safe spend summary appears here (rawtx hex is redacted for HORS preimage hygiene)..."));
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
    connect(m_encodeShieldedAnchorBtn, &QPushButton::clicked, this, &QsbDialog::onEncodeShieldedAnchorClicked);
    connect(m_omniPayloadEdit, &QLineEdit::textChanged, this, &QsbDialog::onOpReturnPayloadChanged);
    connect(m_exportGrindBtn, &QPushButton::clicked, this, &QsbDialog::onExportGrindClicked);
    connect(m_copyGrindBtn, &QPushButton::clicked, this, &QsbDialog::onCopyGrindClicked);
    connect(m_saveGrindBtn, &QPushButton::clicked, this, &QsbDialog::onSaveGrindClicked);
    connect(m_loadSolutionBtn, &QPushButton::clicked, this, &QsbDialog::onLoadSolutionJsonClicked);
    connect(m_createSpendBtn, &QPushButton::clicked, this, &QsbDialog::onCreateSpendClicked);
    connect(m_copySpendHexBtn, &QPushButton::clicked, this, &QsbDialog::onCopySpendHexClicked);
    connect(m_testMempoolBtn, &QPushButton::clicked, this, &QsbDialog::onTestMempoolAcceptClicked);
    connect(m_broadcastSpendBtn, &QPushButton::clicked, this, &QsbDialog::onBroadcastSpendClicked);

    // Invalidate stale cached grind/spend artifacts whenever Step 4 inputs change.
    auto invalidateBoth = [this]() {
        invalidateGrindCache();
        invalidateSpendCache();
    };
    connect(m_spendTxidEdit, &QLineEdit::textChanged, this, invalidateBoth);
    connect(m_spendVoutSpin, qOverload<int>(&QSpinBox::valueChanged), this, invalidateBoth);
    connect(m_spendDestEdit, &QLineEdit::textChanged, this, invalidateBoth);
    connect(m_omniPayloadEdit, &QLineEdit::textChanged, this, invalidateBoth);
    connect(m_helperTxidEdit, &QLineEdit::textChanged, this, invalidateBoth);
    connect(m_helperVoutSpin, qOverload<int>(&QSpinBox::valueChanged), this, invalidateBoth);
    connect(m_helper2TxidEdit, &QLineEdit::textChanged, this, invalidateBoth);
    connect(m_helper2VoutSpin, qOverload<int>(&QSpinBox::valueChanged), this, invalidateBoth);
    connect(m_feeSatSpin, qOverload<int>(&QSpinBox::valueChanged), this, invalidateBoth);
    connect(m_spendLocktimeEdit, &QLineEdit::textChanged, this, [this]() { invalidateSpendCache(); });
    connect(m_spendSequenceEdit, &QLineEdit::textChanged, this, [this]() { invalidateSpendCache(); });
    connect(m_round1Edit, &QLineEdit::textChanged, this, [this]() { invalidateSpendCache(); });
    connect(m_round2Edit, &QLineEdit::textChanged, this, [this]() { invalidateSpendCache(); });
}

void QsbDialog::clearAllState()
{
    m_lastCreatedAddress.clear();
    m_lastCreatedPaymentCode.clear();
    m_lastCreatedScriptHex.clear();
    m_lastCreatedConfig.clear();
    m_lastCreatedScriptSize = 0;
    m_qsbAddrEdit->clear();
    m_createAddrOutput->clear();
    m_copyAddrBtn->setEnabled(false);
    m_copyScriptBtn->setEnabled(false);
    m_copyShareBundleBtn->setEnabled(false);
    m_saveShareBundleBtn->setEnabled(false);

    m_poolStatusOutput->clear();
    m_fundAddrEdit->clear();
    m_regTxidEdit->clear();
    m_regVoutSpin->setValue(0);
    m_fundOutput->clear();

    m_spendTxidEdit->clear();
    m_spendVoutSpin->setValue(0);
    m_spendDestEdit->clear();
    m_shieldedPoolTagEdit->clear();
    m_shieldedEpochSpin->setValue(0);
    m_shieldedStateRootEdit->clear();
    m_omniPayloadEdit->clear();
    m_helperTxidEdit->clear();
    m_helperVoutSpin->setValue(0);
    m_helper2TxidEdit->clear();
    m_helper2VoutSpin->setValue(0);
    m_spendLocktimeEdit->setText(QStringLiteral("0"));
    m_spendSequenceEdit->setText(QStringLiteral("4294967294"));
    m_round1Edit->clear();
    m_round2Edit->clear();
    updateHelper2Enabled();
    invalidateGrindCache();
    invalidateSpendCache();
}

void QsbDialog::invalidateGrindCache()
{
    m_lastGrindBundleJson.clear();
    m_copyGrindBtn->setEnabled(false);
    m_saveGrindBtn->setEnabled(false);
}

void QsbDialog::invalidateSpendCache()
{
    m_lastSpendRawTx.clear();
    m_lastSpendTxid.clear();
    m_lastSpendDestAddr.clear();
    m_lastSpendDestIsQsb = false;
    m_lastSpendDestIsOwnQsb = false;
    m_lastSpendDestQsbVout = 0;
    m_copySpendHexBtn->setEnabled(false);
    m_testMempoolBtn->setEnabled(false);
    m_broadcastSpendBtn->setEnabled(false);
}

void QsbDialog::updateHelper2Enabled()
{
    const bool hasPayload = !m_omniPayloadEdit->text().trimmed().isEmpty();
    m_helper2TxidEdit->setEnabled(hasPayload);
    m_helper2VoutSpin->setEnabled(hasPayload);
    if (!hasPayload) {
        QSignalBlocker b1(m_helper2TxidEdit);
        QSignalBlocker b2(m_helper2VoutSpin);
        m_helper2TxidEdit->clear();
        m_helper2VoutSpin->setValue(0);
    }
}

void QsbDialog::setWalletModel(WalletModel* model)
{
    if (m_walletModel != model) {
        clearAllState();
        m_walletModel = model;
        if (m_walletModel) {
            setStatus(tr("Loaded wallet '%1' — ready for QSB operations.")
                          .arg(m_walletModel->getWalletName()));
        } else {
            setStatus(tr("No wallet is currently loaded."), true);
        }
    }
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
    setStatus(tr("QSB pool status updated (ready outputs: %1).").arg(safeUniInt(ready, 0)));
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
    const UniValue& payCodeVal = find_value(result, "payment_code");
    const UniValue& spkVal = find_value(result, "scriptPubKey");
    const UniValue& sizeVal = find_value(result, "script_size");

    const QString addr = addrVal.isStr() ? QString::fromStdString(addrVal.get_str()) : QString();
    const QString payCode = payCodeVal.isStr() ? QString::fromStdString(payCodeVal.get_str()) : QString();
    const QString spkHex = spkVal.isStr() ? QString::fromStdString(spkVal.get_str()) : QString();
    const int scriptSize = safeUniInt(sizeVal, spkHex.size() / 2);

    m_lastCreatedAddress = addr;
    m_lastCreatedPaymentCode = payCode;
    m_lastCreatedScriptHex = spkHex;
    m_lastCreatedConfig = cfg;
    m_lastCreatedScriptSize = scriptSize;

    m_qsbAddrEdit->setText(addr);
    const bool hasAddr = !addr.isEmpty();
    const bool hasScript = !spkHex.isEmpty();
    const bool hasPayCode = !payCode.isEmpty();
    m_copyAddrBtn->setEnabled(hasAddr);
    m_copyScriptBtn->setEnabled(hasScript);
    m_copyShareBundleBtn->setEnabled(hasPayCode || (hasAddr && hasScript));
    m_saveShareBundleBtn->setEnabled(hasPayCode || (hasAddr && hasScript));
    if (hasAddr) {
        m_fundAddrEdit->setText(addr);
    }

    // Omit multi-KB scriptPubKey and payment_code strings from summary display so the box stays readable;
    // full values are cached in m_lastCreatedScriptHex / m_lastCreatedPaymentCode for Copy/Save buttons.
    UniValue summary(UniValue::VOBJ);
    const std::vector<std::string>& keys = result.getKeys();
    const std::vector<UniValue>& vals = result.getValues();
    for (size_t i = 0; i < keys.size() && i < vals.size(); ++i) {
        if (keys[i] == "scriptPubKey") {
            summary.pushKV(keys[i], "<full bare script ready — use Copy Bare scriptPubKey>");
        } else if (keys[i] == "payment_code") {
            summary.pushKV(keys[i], "<single-string checksummed QSB payment code ready — use Copy QSB Payment Code (qsb1...)>");
        } else {
            summary.pushKV(keys[i], vals[i]);
        }
    }
    m_createAddrOutput->setPlainText(QString::fromStdString(summary.write(2)));
    setStatus(tr("Created QSB address %1 (%2-byte bare script; single-string QSB payment code ready to copy — no JSON needed).")
                  .arg(addr)
                  .arg(scriptSize));
}

void QsbDialog::onCopyAddressClicked()
{
    const QString addr = m_qsbAddrEdit->text().trimmed();
    if (!addr.isEmpty()) {
        GUIUtil::setClipboard(addr);
        setStatus(tr("QSB address copied to clipboard."));
    }
}

void QsbDialog::onCopyScriptClicked()
{
    if (m_lastCreatedScriptHex.isEmpty()) {
        setStatus(tr("No bare scriptPubKey available — create a QSB address first."), true);
        return;
    }
    GUIUtil::setClipboard(m_lastCreatedScriptHex);
    setStatus(tr("Full bare scriptPubKey (%1 bytes) copied to clipboard (public only, zero preimages).")
                  .arg(m_lastCreatedScriptSize));
}

void QsbDialog::onCopyShareBundleClicked()
{
    if (!m_lastCreatedPaymentCode.isEmpty()) {
        GUIUtil::setClipboard(m_lastCreatedPaymentCode);
        setStatus(tr("Checksummed QSB payment code (%1 chars, zero JSON, zero preimages) copied to clipboard — safe to send to any sender.")
                      .arg(m_lastCreatedPaymentCode.size()));
        return;
    }
    if (m_lastCreatedAddress.isEmpty() || m_lastCreatedScriptHex.isEmpty()) {
        setStatus(tr("No QSB payment code available — create a QSB address first."), true);
        return;
    }
    const QString bundleJson = buildPublicShareBundleJson(
        m_lastCreatedAddress, m_lastCreatedScriptHex, m_lastCreatedScriptSize, m_lastCreatedConfig);
    GUIUtil::setClipboard(bundleJson);
    setStatus(tr("Public-only QSB share bundle JSON copied to clipboard (safe to send to a funding party)."));
}

void QsbDialog::onSaveShareBundleClicked()
{
    if (!m_lastCreatedPaymentCode.isEmpty()) {
        const QString filename = QFileDialog::getSaveFileName(
            this,
            tr("Save Checksummed QSB Payment Code"),
            QStringLiteral("qsb_payment_code.txt"),
            tr("Text Files (*.txt);;All Files (*)"));
        if (filename.isEmpty()) return;

        QString saveErr;
        if (!saveSecureJsonFile(filename, (m_lastCreatedPaymentCode + QStringLiteral("\n")).toUtf8(), saveErr)) {
            setStatus(tr("Failed to save QSB payment code to %1: %2").arg(filename, saveErr), true);
            return;
        }
        setStatus(tr("Saved checksummed QSB payment code to %1 (single line, no JSON, permissions 0600).").arg(filename));
        return;
    }
    if (m_lastCreatedAddress.isEmpty() || m_lastCreatedScriptHex.isEmpty()) {
        setStatus(tr("No QSB payment code available — create a QSB address first."), true);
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
    QString saveErr;
    if (!saveSecureJsonFile(filename, bundleJson.toUtf8(), saveErr)) {
        setStatus(tr("Failed to save share bundle to %1: %2").arg(filename, saveErr), true);
        return;
    }
    setStatus(tr("Saved public-only QSB share bundle to %1 (permissions 0600).").arg(filename));
}

void QsbDialog::onFundAddressClicked()
{
    if (!m_walletModel) {
        setStatus(tr("No wallet is currently loaded."), true);
        return;
    }
    const QString addr = m_fundAddrEdit->text().trimmed();
    const QString amtStr = m_fundAmountEdit->text().trimmed();
    CAmount sats = 0;
    if (addr.isEmpty() || !BitcoinUnits::parse(BitcoinUnits::BTC, amtStr, &sats) ||
        sats <= 0 || !MoneyRange(sats)) {
        setStatus(tr("Enter a valid QSB address/payment code and positive BTC amount (up to 8 decimal places)."), true);
        return;
    }

    const QString formattedAmt = BitcoinUnits::format(
        BitcoinUnits::BTC, sats, /*plussign=*/false, BitcoinUnits::SeparatorStyle::NEVER);

    const QString displayTarget = (addr.size() > 80)
        ? tr("%1...%2 (%3-char QSB payment code)").arg(addr.left(24), addr.right(12)).arg(addr.size())
        : addr;

    const auto confirm = QMessageBox::question(
        this,
        tr("Confirm QSB Funding"),
        tr("Fund QSB target:\n%1\n\nAmount: %2 BTC\n\nThis broadcasts a real funding transaction from your wallet. Continue?")
            .arg(displayTarget, formattedAmt),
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
    params.push_back(ValueFromAmount(sats));

    UniValue result;
    QString err;
    if (!runWalletRpc("fundqsbaddress", params, result, err)) {
        setStatus(tr("fundqsbaddress failed: %1").arg(err), true);
        return;
    }
    m_fundOutput->setPlainText(QString::fromStdString(result.write(2)));
    const UniValue& txidVal = find_value(result, "txid");
    const UniValue& voutVal = find_value(result, "vout");
    const UniValue& extVal = find_value(result, "external");
    const bool isExternal = extVal.isBool() && extVal.get_bool();
    if (isExternal) {
        const QString txidStr = txidVal.isStr() ? QString::fromStdString(txidVal.get_str()) : QString();
        const int voutIdx = voutVal.isNum() ? safeUniInt(voutVal, 0) : 0;
        setStatus(tr("Funded EXTERNAL recipient QSB payment code (%1:%2). Share that txid:vout with the recipient so they can register it.")
                      .arg(txidStr)
                      .arg(voutIdx));
    } else {
        if (txidVal.isStr()) {
            m_spendTxidEdit->setText(QString::fromStdString(txidVal.get_str()));
        }
        if (voutVal.isNum()) {
            m_spendVoutSpin->setValue(safeUniInt(voutVal, 0));
        }
        setStatus(tr("QSB address funded and outpoint registered."));
    }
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
                 .arg(confs.isNum() ? QString::number(safeUniInt(confs, 0)) : QStringLiteral("0 / mempool"));

    int qsbFound = 0;
    int firstQsbVout = -1;
    int displayed = 0;
    size_t totalVouts = 0;
    const UniValue& vouts = find_value(result, "vout");
    if (vouts.isArray()) {
        totalVouts = vouts.size();
        for (size_t i = 0; i < vouts.size(); ++i) {
            const UniValue& vo = vouts[i];
            const UniValue& spk = find_value(vo, "scriptPubKey");
            const UniValue& typeVal = find_value(spk, "type");
            const UniValue& addrVal = find_value(spk, "address");
            const UniValue& valVal = find_value(vo, "value");
            const UniValue& nVal = find_value(vo, "n");
            const int voutIdx = safeUniInt(nVal, static_cast<int>(i));
            const QString typeStr = typeVal.isStr() ? QString::fromStdString(typeVal.get_str()) : QStringLiteral("unknown");
            const QString addrStr = addrVal.isStr() ? QString::fromStdString(addrVal.get_str()) : QString();
            const QString valStr = valVal.isNum() ? QString::fromStdString(valVal.getValStr()) : QStringLiteral("0");

            if (typeStr == QStringLiteral("qsb_bare")) {
                ++qsbFound;
                if (qsbFound == 1) {
                    firstQsbVout = voutIdx;
                    m_regVoutSpin->setValue(voutIdx);
                    if (!addrStr.isEmpty()) {
                        m_fundAddrEdit->setText(addrStr);
                    }
                }
                if (displayed < MAX_INSPECT_DISPLAY_VOUTS) {
                    lines << tr("  vout %1: [QUANTUM-SAFE QSB] %2 BTC -> %3").arg(voutIdx).arg(valStr, addrStr);
                    ++displayed;
                }
            } else if (displayed < MAX_INSPECT_DISPLAY_VOUTS) {
                lines << tr("  vout %1: [%2] %3 BTC %4").arg(voutIdx).arg(typeStr, valStr, addrStr);
                ++displayed;
            }
        }
        if (totalVouts > static_cast<size_t>(displayed)) {
            lines << tr("  ... and %1 more output(s) omitted").arg(static_cast<qulonglong>(totalVouts - displayed));
        }
    }

    m_fundOutput->setPlainText(lines.join(QStringLiteral("\n")));
    if (qsbFound > 1) {
        setStatus(tr("Detected %1 bare QSB outputs — auto-filled first QSB output (vout %2); verify vout before registering.")
                      .arg(qsbFound)
                      .arg(firstQsbVout));
    } else if (qsbFound == 1) {
        setStatus(tr("Detected 1 bare QSB output (vout %1) — auto-filled QSB address & vout for registration.").arg(firstQsbVout));
    } else {
        setStatus(tr("Inspected transaction %1 (no bare QSB outputs found).").arg(txid));
    }
}

void QsbDialog::onRegisterFundingClicked()
{
    if (!m_walletModel) {
        setStatus(tr("No wallet is currently loaded."), true);
        return;
    }
    const QString addr = m_fundAddrEdit->text().trimmed();
    const QString txid = m_regTxidEdit->text().trimmed();
    if (addr.isEmpty() || txid.size() != 64) {
        setStatus(tr("Enter a QSB address and 64-hex funding txid to register."), true);
        return;
    }

    WalletModel::UnlockContext ctx(m_walletModel->requestUnlock());
    if (!ctx.isValid()) {
        setStatus(tr("Wallet unlock cancelled."), true);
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

void QsbDialog::onEncodeShieldedAnchorClicked()
{
    QString anchorHex, err;
    if (!buildShieldedMsc1AnchorHex(
            m_shieldedPoolTagEdit->text(),
            static_cast<quint32>(m_shieldedEpochSpin->value()),
            m_shieldedStateRootEdit->text(),
            anchorHex,
            err)) {
        setStatus(err, true);
        return;
    }
    m_omniPayloadEdit->setText(anchorHex);
    setStatus(tr("Encoded 48-byte Shielded Pool MSC1 checkpoint anchor (uses 2 helpers + quantum SIGHASH_ALL pinning)."));
}

void QsbDialog::onOpReturnPayloadChanged()
{
    updateHelper2Enabled();
}

void QsbDialog::onExportGrindClicked()
{
    if (!m_walletModel) {
        setStatus(tr("No wallet is currently loaded."), true);
        return;
    }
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
    const QString helper2Txid = omniHex.isEmpty() ? QString() : m_helper2TxidEdit->text().trimmed();
    if (!helperTxid.isEmpty() && helperTxid.size() != 64) {
        setStatus(tr("Helper 1 UTXO txid must be 64 hex characters (or left empty to auto-select)."), true);
        return;
    }
    if (!helper2Txid.isEmpty() && helper2Txid.size() != 64) {
        setStatus(tr("Helper 2 UTXO txid must be 64 hex characters (or left empty to auto-select)."), true);
        return;
    }

    // exportqsbgrind reads strictly public metadata (zero secret HORS preimages)
    // and works while an encrypted wallet remains locked.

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
        invalidateGrindCache();
        setStatus(tr("exportqsbgrind failed: %1").arg(err), true);
        return;
    }

    QString safetyErr;
    if (!validatePublicGrindBundle(result, safetyErr)) {
        invalidateGrindCache();
        setStatus(safetyErr, true);
        return;
    }

    // Pin the exact helper outpoints selected by exportqsbgrind so createqsbspend
    // builds the byte-identical transaction whose sighashes were ground.
    // Block change signals during programmatic pinning so we do not invalidate
    // the bundle we are populating right now.
    {
        QSignalBlocker b1(m_helperTxidEdit);
        QSignalBlocker b2(m_helperVoutSpin);
        QSignalBlocker b3(m_helper2TxidEdit);
        QSignalBlocker b4(m_helper2VoutSpin);

        const UniValue& helperTxVal = find_value(result, "helper_txid");
        const UniValue& helperVoutVal = find_value(result, "helper_vout");
        if (helperTxVal.isStr()) {
            m_helperTxidEdit->setText(QString::fromStdString(helperTxVal.get_str()));
        }
        if (helperVoutVal.isNum()) {
            m_helperVoutSpin->setValue(safeUniInt(helperVoutVal, 0));
        }
        const UniValue& helper2TxVal = find_value(result, "helper2_txid");
        const UniValue& helper2VoutVal = find_value(result, "helper2_vout");
        if (helper2TxVal.isStr()) {
            m_helper2TxidEdit->setText(QString::fromStdString(helper2TxVal.get_str()));
            if (helper2VoutVal.isNum()) {
                m_helper2VoutSpin->setValue(safeUniInt(helper2VoutVal, 0));
            }
        } else {
            m_helper2TxidEdit->clear();
            m_helper2VoutSpin->setValue(0);
        }
    }

    m_lastGrindBundleJson = QString::fromStdString(result.write(2));
    m_copyGrindBtn->setEnabled(true);
    m_saveGrindBtn->setEnabled(true);
    invalidateSpendCache();

    // Compact summary in the UI preview while keeping full bundle in m_lastGrindBundleJson
    UniValue summary(UniValue::VOBJ);
    summary.pushKV("contains_preimages", false);
    summary.pushKV("payload_type", payloadKind.toStdString());
    for (const char* key : {"funding_txid", "funding_vout", "helper_txid", "helper_vout",
                            "helper2_txid", "helper2_vout", "input_count", "vout_count",
                            "qsb_input_index", "omni_payload_hex",
                            "dest_address", "dest_is_qsb", "dest_is_own_qsb", "output_value_sat", "fee_sat",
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
    GUIUtil::setClipboard(m_lastGrindBundleJson);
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

    QString saveErr;
    if (!saveSecureJsonFile(filename, m_lastGrindBundleJson.toUtf8(), saveErr)) {
        setStatus(tr("Failed to save grind bundle to %1: %2").arg(filename, saveErr), true);
        return;
    }
    setStatus(tr("Saved public-only GPU grind bundle to %1 (permissions 0600; safe to transfer to GPU machine).").arg(filename));
}

void QsbDialog::onLoadSolutionJsonClicked()
{
    const QString filename = QFileDialog::getOpenFileName(
        this,
        tr("Load GPU Grind Solution JSON"),
        QString(),
        tr("JSON Files (*.json);;All Files (*)"));
    if (filename.isEmpty()) return;

    const QFileInfo info(filename);
    if (!info.exists() || !info.isFile()) {
        setStatus(tr("Refusing to read %1: not a regular file.").arg(filename), true);
        return;
    }
    if (info.size() > MAX_SOLUTION_FILE_BYTES) {
        setStatus(tr("Refusing to read %1: file exceeds %2 KiB safety limit.")
                      .arg(filename)
                      .arg(MAX_SOLUTION_FILE_BYTES / 1024),
                  true);
        return;
    }

    QFile file(filename);
    if (!file.open(QIODevice::ReadOnly)) {
        setStatus(tr("Failed to open solution file %1: %2").arg(filename, file.errorString()), true);
        return;
    }
    const QByteArray rawBytes = file.read(MAX_SOLUTION_FILE_BYTES + 1);
    file.close();
    if (rawBytes.size() > MAX_SOLUTION_FILE_BYTES) {
        setStatus(tr("Refusing to parse %1: file exceeds %2 KiB safety limit.")
                      .arg(filename)
                      .arg(MAX_SOLUTION_FILE_BYTES / 1024),
                  true);
        return;
    }
    const QString contents = QString::fromUtf8(rawBytes);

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
    const quint32 locktime = m_spendLocktimeEdit->text().trimmed().toUInt(&okLock, 0);
    bool okSeq = false;
    const quint32 sequence = m_spendSequenceEdit->text().trimmed().toUInt(&okSeq, 0);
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
    const QString helper2Txid = omniHex.isEmpty() ? QString() : m_helper2TxidEdit->text().trimmed();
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
        invalidateSpendCache();
        setStatus(tr("createqsbspend failed: %1").arg(err), true);
        return;
    }

    const UniValue& rawTxVal = find_value(result, "rawtx");
    const UniValue& txidVal = find_value(result, "txid");
    const UniValue& destAddrVal = find_value(result, "dest_address");
    const UniValue& destIsQsbVal = find_value(result, "dest_is_qsb");
    const UniValue& destIsOwnQsbVal = find_value(result, "dest_is_own_qsb");
    const UniValue& destQsbVoutVal = find_value(result, "dest_qsb_vout");

    m_lastSpendRawTx = rawTxVal.isStr() ? QString::fromStdString(rawTxVal.get_str()) : QString();
    m_lastSpendTxid = txidVal.isStr() ? QString::fromStdString(txidVal.get_str()) : QString();
    m_lastSpendDestAddr = destAddrVal.isStr() ? QString::fromStdString(destAddrVal.get_str()) : dest;
    m_lastSpendDestIsQsb = destIsQsbVal.isBool() && destIsQsbVal.get_bool();
    m_lastSpendDestIsOwnQsb = destIsOwnQsbVal.isBool() && destIsOwnQsbVal.get_bool();
    m_lastSpendDestQsbVout = safeUniInt(destQsbVoutVal, 0);

    const bool hasRawTx = !m_lastSpendRawTx.isEmpty();
    m_copySpendHexBtn->setEnabled(hasRawTx);
    m_testMempoolBtn->setEnabled(hasRawTx);
    m_broadcastSpendBtn->setEnabled(hasRawTx);

    // Redact the raw transaction hex from the text widget because it contains
    // revealed one-time HORS preimages for this spend; show metadata + warnings.
    UniValue summary(UniValue::VOBJ);
    const std::vector<std::string>& keys = result.getKeys();
    const std::vector<UniValue>& vals = result.getValues();
    for (size_t i = 0; i < keys.size() && i < vals.size(); ++i) {
        if (keys[i] == "rawtx") {
            summary.pushKV("rawtx", "<signed tx with revealed HORS preimages — redacted; use Copy Raw TX Hex (auto-clears in 60s)>");
            summary.pushKV("rawtx_bytes", static_cast<int>(m_lastSpendRawTx.size() / 2));
        } else {
            summary.pushKV(keys[i], vals[i]);
        }
    }
    m_spendOutput->setPlainText(QString::fromStdString(summary.write(2)));
    setStatus(tr("Quantum-safe spend built (%1). Click Test Mempool Accept before broadcasting.").arg(payloadKind));
}

void QsbDialog::onCopySpendHexClicked()
{
    if (m_lastSpendRawTx.isEmpty()) {
        setStatus(tr("No signed spend transaction hex available yet."), true);
        return;
    }
    const QString copied = m_lastSpendRawTx;
    GUIUtil::setClipboard(copied);
    QTimer::singleShot(SPEND_CLIPBOARD_CLEAR_MS, this, [copied]() {
        if (QClipboard* cb = QApplication::clipboard()) {
            if (cb->text(QClipboard::Clipboard) == copied) {
                cb->clear(QClipboard::Clipboard);
            }
            if (cb->supportsSelection() && cb->text(QClipboard::Selection) == copied) {
                cb->clear(QClipboard::Selection);
            }
        }
    });
    setStatus(tr("Signed quantum-safe spend rawtx hex copied to clipboard (will auto-clear in 60 seconds)."));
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

    QString detail;
    if (m_lastSpendDestIsOwnQsb) {
        detail = tr("Destination (own QSB-to-QSB rotation): %1 (vout %2)")
                     .arg(m_lastSpendDestAddr)
                     .arg(m_lastSpendDestQsbVout);
    } else if (m_lastSpendDestIsQsb) {
        detail = tr("Destination (external QSB recipient): %1 (vout %2)")
                     .arg(m_lastSpendDestAddr)
                     .arg(m_lastSpendDestQsbVout);
    } else {
        detail = tr("Destination: %1").arg(m_lastSpendDestAddr);
    }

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
    const bool rotatedOwnQsb = m_lastSpendDestIsOwnQsb;
    const bool paidExternalQsb = m_lastSpendDestIsQsb && !m_lastSpendDestIsOwnQsb;
    const QString rotatedAddr = m_lastSpendDestAddr;
    const int rotatedVout = m_lastSpendDestQsbVout;

    // Clear signed spend cache immediately after broadcast to prevent duplicate
    // rebroadcasts or stale rawtx retention.
    invalidateSpendCache();
    invalidateGrindCache();

    m_spendOutput->setPlainText(tr("Broadcast TXID: %1").arg(broadcastTxid));
    if (paidExternalQsb) {
        setStatus(tr("Quantum-safe spend broadcast to external QSB recipient (%1:%2). Share that txid:vout with the recipient so they can register it.")
                      .arg(broadcastTxid)
                      .arg(rotatedVout));
        return;
    }
    setStatus(tr("Quantum-safe spend broadcast successfully: %1").arg(broadcastTxid));

    if (rotatedOwnQsb && !rotatedAddr.isEmpty() && broadcastTxid.size() == 64 && m_walletModel) {
        const auto regConfirm = QMessageBox::question(
            this,
            tr("Register Rotated QSB UTXO"),
            tr("Your spend paid a pending QSB address (%1) at vout %2.\n\n"
               "Register %3:%2 in your wallet now so you can spend it later?")
                .arg(rotatedAddr)
                .arg(rotatedVout)
                .arg(broadcastTxid),
            QMessageBox::Yes | QMessageBox::No,
            QMessageBox::Yes);
        if (regConfirm == QMessageBox::Yes) {
            WalletModel::UnlockContext ctx(m_walletModel->requestUnlock());
            if (!ctx.isValid()) {
                setStatus(tr("Broadcast succeeded (%1), but wallet unlock for auto-registration was cancelled.").arg(broadcastTxid), true);
                return;
            }
            UniValue regParams(UniValue::VARR);
            regParams.push_back(rotatedAddr.toStdString());
            regParams.push_back(broadcastTxid.toStdString());
            regParams.push_back(rotatedVout);
            UniValue regRes;
            QString regErr;
            if (runWalletRpc("registerqsbfunding", regParams, regRes, regErr)) {
                m_spendTxidEdit->setText(broadcastTxid);
                m_spendVoutSpin->setValue(rotatedVout);
                m_fundOutput->setPlainText(QString::fromStdString(regRes.write(2)));
                setStatus(tr("Broadcast %1 and registered rotated QSB UTXO %1:%2.")
                              .arg(broadcastTxid)
                              .arg(rotatedVout));
            } else {
                setStatus(tr("Broadcast succeeded (%1), but auto-registration failed: %2").arg(broadcastTxid, regErr), true);
            }
        }
    }
}
