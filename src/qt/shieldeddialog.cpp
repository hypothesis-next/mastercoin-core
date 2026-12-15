// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/shieldeddialog.h>

#include <chainparams.h>
#include <hash.h>
#include <qt/guiutil.h>
#include <util/strencodings.h>

#include <QApplication>
#include <QClipboard>
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPlainTextEdit>
#include <QProcess>
#include <QProcessEnvironment>
#include <QPushButton>
#include <QRandomGenerator>
#include <QSaveFile>
#include <QScrollArea>
#include <QSpinBox>
#include <QStandardPaths>
#include <QTableWidget>
#include <QTimer>
#include <QVBoxLayout>

#include <algorithm>
#include <array>
#include <cctype>
#include <limits>
#include <vector>

namespace {
constexpr int kRequestTimeoutMs = 15000;
constexpr char kShieldedBech32Alphabet[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
constexpr uint8_t kShieldedAddrVersion = 1;
constexpr size_t kSpendPkBytes = 33;
constexpr size_t kX25519PkBytes = 32;
constexpr size_t kMlkem768EkBytes = 1184;
constexpr size_t kShieldedPayloadBytes = 1 + kSpendPkBytes + kX25519PkBytes + kMlkem768EkBytes; // 1250
constexpr size_t kMaxShieldedAddrChars = 2200;

std::array<unsigned char, 4> computeShieldedAddrChecksum(const std::vector<unsigned char>& payload,
                                                         const std::string& hrp = "msc")
{
    static constexpr char kDomain[] = "Mastercoin:ShieldedAddr:v1:";
    CHash256 hasher;
    hasher.Write(MakeUCharSpan(std::string(kDomain)));
    if (hrp != "msc") {
        hasher.Write(MakeUCharSpan(hrp));
        const unsigned char sep = ':';
        hasher.Write(Span<const unsigned char>(&sep, 1));
    }
    hasher.Write(payload);
    unsigned char digest[CHash256::OUTPUT_SIZE];
    hasher.Finalize(digest);
    return {digest[0], digest[1], digest[2], digest[3]};
}

QString activeShieldedNetworkName()
{
    const std::string net = Params().NetworkIDString();
    if (net == CBaseChainParams::SIGNET) return QStringLiteral("signet");
    if (net == CBaseChainParams::TESTNET) return QStringLiteral("testnet");
    if (net == CBaseChainParams::REGTEST) return QStringLiteral("regtest");
    return QStringLiteral("mainnet");
}

QString activeShieldedHrp()
{
    const std::string net = Params().NetworkIDString();
    if (net == CBaseChainParams::SIGNET || net == CBaseChainParams::TESTNET) {
        return QStringLiteral("tmsc");
    }
    if (net == CBaseChainParams::REGTEST) {
        return QStringLiteral("rmsc");
    }
    return QStringLiteral("msc");
}

bool parseExactHexBytes(const QString& hexStr, size_t expectedBytes, std::vector<unsigned char>& out)
{
    const std::string s = hexStr.trimmed().toStdString();
    if (s.size() != expectedBytes * 2 || !IsHex(s)) {
        return false;
    }
    out = ParseHex(s);
    return out.size() == expectedBytes;
}

bool isAllZero(const std::vector<unsigned char>& v)
{
    return std::all_of(v.begin(), v.end(), [](unsigned char b) { return b == 0; });
}

void attachTimeout(QNetworkReply* reply, int timeoutMs)
{
    QTimer::singleShot(timeoutMs, reply, [reply]() {
        if (reply->isRunning()) reply->abort();
    });
}

QString findSiblingBinary(const QString& baseName)
{
#ifdef Q_OS_WIN
    const QString binName = baseName.endsWith(QStringLiteral(".exe")) ? baseName : baseName + QStringLiteral(".exe");
#else
    const QString binName = baseName;
#endif
    const QString appDir = QCoreApplication::applicationDirPath();
    const QString sibling = QDir(appDir).filePath(binName);
    if (QFileInfo::exists(sibling) && QFileInfo(sibling).isExecutable()) {
        return sibling;
    }
    return QStandardPaths::findExecutable(binName);
}
} // namespace

bool ShieldedDialog::isLocalhostUrl(const QUrl& url)
{
    if (!url.isValid()) return false;
    const QString scheme = url.scheme().toLower();
    if (scheme != QStringLiteral("http")) return false;
    const QString host = url.host().toLower();
    return host == QStringLiteral("127.0.0.1") ||
           host == QStringLiteral("localhost") ||
           host == QStringLiteral("::1");
}

QString ShieldedDialog::generateLoopbackTokenHex()
{
    QByteArray raw(32, 0);
    auto* rng = QRandomGenerator::system();
    for (int i = 0; i < 8; ++i) {
        const quint32 w = rng->generate();
        raw[i * 4 + 0] = static_cast<char>((w >> 24) & 0xff);
        raw[i * 4 + 1] = static_cast<char>((w >> 16) & 0xff);
        raw[i * 4 + 2] = static_cast<char>((w >> 8) & 0xff);
        raw[i * 4 + 3] = static_cast<char>(w & 0xff);
    }
    return QString::fromLatin1(raw.toHex());
}

bool ShieldedDialog::encodeUnifiedAddress(const QString& spendPkHex,
                                          const QString& x25519PkHex,
                                          const QString& mlkem768EkHex,
                                          QString& unifiedAddrOut,
                                          QString& errOut,
                                          const QString& hrp)
{
    const std::string hrpStd = hrp.trimmed().toLower().toStdString();
    if (hrpStd != "msc" && hrpStd != "tmsc" && hrpStd != "rmsc") {
        errOut = QObject::tr("Unsupported shielded address HRP (expected msc, tmsc, or rmsc).");
        return false;
    }
    std::vector<unsigned char> sp, xp, ek;
    if (!parseExactHexBytes(spendPkHex, kSpendPkBytes, sp) || (sp[0] != 0x02 && sp[0] != 0x03)) {
        errOut = QObject::tr("spend_pk must be a 33-byte compressed secp256k1 pubkey hex.");
        return false;
    }
    if (!parseExactHexBytes(x25519PkHex, kX25519PkBytes, xp) || isAllZero(xp)) {
        errOut = QObject::tr("x25519_pk must be a 32-byte non-zero hex key.");
        return false;
    }
    if (!parseExactHexBytes(mlkem768EkHex, kMlkem768EkBytes, ek) || isAllZero(ek)) {
        errOut = QObject::tr("mlkem768_ek must be a 1184-byte non-zero ML-KEM-768 encapsulation key hex.");
        return false;
    }

    std::vector<unsigned char> payload;
    payload.reserve(kShieldedPayloadBytes + 4);
    payload.push_back(kShieldedAddrVersion);
    payload.insert(payload.end(), sp.begin(), sp.end());
    payload.insert(payload.end(), xp.begin(), xp.end());
    payload.insert(payload.end(), ek.begin(), ek.end());

    const auto cksum = computeShieldedAddrChecksum(payload, hrpStd);
    payload.insert(payload.end(), cksum.begin(), cksum.end());

    std::vector<unsigned char> five_bit;
    five_bit.reserve((payload.size() * 8 + 4) / 5);
    ConvertBits<8, 5, true>([&](unsigned char v) { five_bit.push_back(v); }, payload.begin(), payload.end());
    std::string encoded = hrpStd + "1";
    encoded.reserve(hrpStd.size() + 1 + five_bit.size());
    for (unsigned char v : five_bit) {
        encoded.push_back(kShieldedBech32Alphabet[v & 31]);
    }
    unifiedAddrOut = QString::fromStdString(encoded);
    return true;
}

bool ShieldedDialog::decodeRecipientAddress(const QString& input,
                                            QString& spendPkHexOut,
                                            QString& x25519PkHexOut,
                                            QString& mlkem768EkHexOut,
                                            QString& errOut,
                                            const QString& expectedHrp)
{
    const std::string expHrp = expectedHrp.trimmed().toLower().toStdString();
    if (expHrp != "msc" && expHrp != "tmsc" && expHrp != "rmsc") {
        errOut = QObject::tr("Unsupported expected shielded address HRP.");
        return false;
    }
    const std::string expPrefix = expHrp + "1";
    const QString trimmed = input.trimmed();
    if (trimmed.isEmpty()) {
        errOut = QObject::tr("Enter a recipient shielded address (%1...).").arg(QString::fromStdString(expPrefix));
        return false;
    }

    // Backward-compatible legacy JSON support if user pastes old daemon output.
    if (trimmed.startsWith(QLatin1Char('{'))) {
        const QJsonDocument doc = QJsonDocument::fromJson(trimmed.toUtf8());
        if (!doc.isObject()) {
            errOut = QObject::tr("Invalid legacy shielded address JSON.");
            return false;
        }
        const QJsonObject obj = doc.object();
        const QString spHex = obj.value(QStringLiteral("spend_pk")).toString().trimmed();
        const QString xpHex = obj.value(QStringLiteral("x25519_pk")).toString().trimmed();
        const QString ekHex = obj.value(QStringLiteral("mlkem768_ek")).toString().trimmed();
        QString probe;
        if (!encodeUnifiedAddress(spHex, xpHex, ekHex, probe, errOut, QString::fromStdString(expHrp))) {
            return false;
        }
        spendPkHexOut = spHex.toLower();
        x25519PkHexOut = xpHex.toLower();
        mlkem768EkHexOut = ekHex.toLower();
        return true;
    }

    const std::string raw = trimmed.toStdString();
    if (raw.size() > kMaxShieldedAddrChars) {
        errOut = QObject::tr("Shielded address exceeds maximum allowed length.");
        return false;
    }
    bool hasLower = false;
    bool hasUpper = false;
    std::string lower;
    lower.reserve(raw.size());
    for (unsigned char c : raw) {
        if (c >= 'a' && c <= 'z') hasLower = true;
        if (c >= 'A' && c <= 'Z') hasUpper = true;
        lower.push_back(static_cast<char>(std::tolower(c)));
    }
    if (hasLower && hasUpper) {
        errOut = QObject::tr("Shielded address must not mix uppercase and lowercase characters.");
        return false;
    }
    if (lower.rfind(expPrefix, 0) != 0 || lower.size() <= expPrefix.size()) {
        errOut = QObject::tr("Shielded address network mismatch: expected '%1...'.").arg(QString::fromStdString(expPrefix));
        return false;
    }

    static const std::array<int8_t, 128> rev = []() {
        std::array<int8_t, 128> t;
        t.fill(-1);
        for (int i = 0; i < 32; ++i) {
            t[static_cast<unsigned char>(kShieldedBech32Alphabet[i])] = static_cast<int8_t>(i);
        }
        return t;
    }();

    std::vector<unsigned char> five_bit;
    five_bit.reserve(lower.size() - expPrefix.size());
    for (size_t i = expPrefix.size(); i < lower.size(); ++i) {
        const unsigned char ch = static_cast<unsigned char>(lower[i]);
        if (ch >= 128 || rev[ch] < 0) {
            errOut = QObject::tr("Shielded address contains invalid character.");
            return false;
        }
        five_bit.push_back(static_cast<unsigned char>(rev[ch]));
    }

    std::vector<unsigned char> wire;
    if (!ConvertBits<5, 8, false>([&](unsigned char b) { wire.push_back(b); }, five_bit.begin(), five_bit.end())) {
        errOut = QObject::tr("Shielded address has invalid base32 padding.");
        return false;
    }
    if (wire.size() != kShieldedPayloadBytes + 4) {
        errOut = QObject::tr("Shielded address length is invalid.");
        return false;
    }

    std::vector<unsigned char> payload(wire.begin(), wire.end() - 4);
    const auto expectedCksum = computeShieldedAddrChecksum(payload, expHrp);
    if (!std::equal(expectedCksum.begin(), expectedCksum.end(), wire.end() - 4)) {
        errOut = QObject::tr("Shielded address checksum mismatch (corrupted or mistyped).");
        return false;
    }
    if (payload[0] != kShieldedAddrVersion) {
        errOut = QObject::tr("Unsupported shielded address version.");
        return false;
    }

    std::vector<unsigned char> sp(payload.begin() + 1, payload.begin() + 1 + kSpendPkBytes);
    std::vector<unsigned char> xp(payload.begin() + 1 + kSpendPkBytes, payload.begin() + 1 + kSpendPkBytes + kX25519PkBytes);
    std::vector<unsigned char> ek(payload.begin() + 1 + kSpendPkBytes + kX25519PkBytes, payload.end());
    if ((sp[0] != 0x02 && sp[0] != 0x03) || isAllZero(xp) || isAllZero(ek)) {
        errOut = QObject::tr("Shielded address contains invalid public key bytes.");
        return false;
    }

    spendPkHexOut = QString::fromStdString(HexStr(sp));
    x25519PkHexOut = QString::fromStdString(HexStr(xp));
    mlkem768EkHexOut = QString::fromStdString(HexStr(ek));
    return true;
}

ShieldedDialog::~ShieldedDialog()
{
    if (m_daemonProc && m_daemonProc->state() != QProcess::NotRunning) {
        m_daemonProc->terminate();
        if (!m_daemonProc->waitForFinished(1500)) {
            m_daemonProc->kill();
            m_daemonProc->waitForFinished(1000);
        }
    }
}

ShieldedDialog::ShieldedDialog(QWidget* parent)
    : QWidget(parent),
      m_nam(new QNetworkAccessManager(this)),
      m_daemonProc(new QProcess(this))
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

    // Header
    auto* titleLabel = new QLabel(tr("<b>Mastercoin Shielded Layer</b> — Hybrid PQ (ML-KEM-768 + X25519) Private Wallet"), content);
    titleLabel->setWordWrap(true);
    mainLayout->addWidget(titleLabel);

    // 1. Daemon Connection Group
    auto* connGroup = new QGroupBox(tr("Local Shielded Wallet Daemon (Loopback Only)"), content);
    auto* connLayout = new QFormLayout(connGroup);

    m_urlEdit = new QLineEdit(QStringLiteral("http://127.0.0.1:18710"), connGroup);
    m_urlEdit->setPlaceholderText(QStringLiteral("http://127.0.0.1:18710"));
    connLayout->addRow(tr("Wallet Daemon URL:"), m_urlEdit);

    m_tokenEdit = new QLineEdit(connGroup);
    m_tokenEdit->setEchoMode(QLineEdit::Password);
    m_tokenEdit->setPlaceholderText(tr("Auto-generated on Start Local Daemon, or paste 64-hex --token-hex"));
    connLayout->addRow(tr("Bearer Token (hex):"), m_tokenEdit);

    auto* walletFileRow = new QHBoxLayout();
    m_walletFileEdit = new QLineEdit(connGroup);
    m_walletFileEdit->setPlaceholderText(tr("Optional encrypted wallet file (e.g. shielded.mcw) — leave blank for ephemeral"));
    m_browseWalletFileBtn = new QPushButton(tr("Browse..."), connGroup);
    walletFileRow->addWidget(m_walletFileEdit);
    walletFileRow->addWidget(m_browseWalletFileBtn);
    connLayout->addRow(tr("Encrypted Wallet (.mcw):"), walletFileRow);

    auto* connBtnRow = new QHBoxLayout();
    m_startDaemonBtn = new QPushButton(tr("Start Local Daemon"), connGroup);
    m_syncBtn = new QPushButton(tr("Sync Pool"), connGroup);
    m_refreshBtn = new QPushButton(tr("Refresh Address && Balances"), connGroup);
    connBtnRow->addWidget(m_startDaemonBtn);
    connBtnRow->addWidget(m_syncBtn);
    connBtnRow->addWidget(m_refreshBtn);
    connBtnRow->addStretch();
    connLayout->addRow(QString(), connBtnRow);

    m_statusLabel = new QLabel(tr("Idle — click Start Local Daemon (zero-config) or connect to an existing local wallet."), connGroup);
    m_statusLabel->setWordWrap(true);
    connLayout->addRow(tr("Status:"), m_statusLabel);

    m_backupStatusLabel = new QLabel(tr("Backup status: not yet checked — click Refresh after connecting."), connGroup);
    m_backupStatusLabel->setWordWrap(true);
    connLayout->addRow(tr("Persistence:"), m_backupStatusLabel);
    mainLayout->addWidget(connGroup);

    // 2. Hybrid PQ Shielded Address Group
    auto* addrGroup = new QGroupBox(tr("Receiving Shielded Address (Hybrid Post-Quantum msc1...)"), content);
    auto* addrLayout = new QVBoxLayout(addrGroup);
    m_addressDisplay = new QPlainTextEdit(addrGroup);
    m_addressDisplay->setReadOnly(true);
    m_addressDisplay->setMaximumHeight(90);
    m_addressDisplay->setPlaceholderText(tr("Click Refresh to load your unified msc1... Hybrid PQ shielded address..."));
    addrLayout->addWidget(m_addressDisplay);

    auto* addrBtnRow = new QHBoxLayout();
    m_copyAddrBtn = new QPushButton(tr("Copy Shielded Address (msc1...)"), addrGroup);
    m_copyAddrBtn->setEnabled(false);
    addrBtnRow->addWidget(m_copyAddrBtn);
    addrBtnRow->addStretch();
    addrLayout->addLayout(addrBtnRow);
    mainLayout->addWidget(addrGroup);

    // 3. Shielded Balances Group
    auto* balGroup = new QGroupBox(tr("Shielded Balances"), content);
    auto* balLayout = new QVBoxLayout(balGroup);
    m_noteCountLabel = new QLabel(tr("Owned shielded notes: 0"), balGroup);
    balLayout->addWidget(m_noteCountLabel);

    m_balancesTable = new QTableWidget(0, 2, balGroup);
    m_balancesTable->setHorizontalHeaderLabels({tr("Asset / Property ID"), tr("Shielded Balance (base units)")});
    m_balancesTable->horizontalHeader()->setStretchLastSection(true);
    m_balancesTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_balancesTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_balancesTable->setMaximumHeight(140);
    balLayout->addWidget(m_balancesTable);
    mainLayout->addWidget(balGroup);

    // 4. Private Send Group
    auto* sendGroup = new QGroupBox(tr("Private Shielded Send (0 vB on L1)"), content);
    auto* sendLayout = new QFormLayout(sendGroup);

    m_recipientJsonEdit = new QPlainTextEdit(sendGroup);
    m_recipientJsonEdit->setMaximumHeight(72);
    m_recipientJsonEdit->setPlaceholderText(tr("Paste recipient's unified shielded address (msc1...)"));
    sendLayout->addRow(tr("Recipient Address:"), m_recipientJsonEdit);

    m_assetIdSpin = new QSpinBox(sendGroup);
    m_assetIdSpin->setRange(1, 2147483647);
    m_assetIdSpin->setValue(1);
    sendLayout->addRow(tr("Asset / Property ID:"), m_assetIdSpin);

    m_amountEdit = new QLineEdit(sendGroup);
    m_amountEdit->setPlaceholderText(tr("Amount in base units (u64, e.g. 100000000 = 1.0 divisible)"));
    sendLayout->addRow(tr("Amount (base units):"), m_amountEdit);

    m_memoEdit = new QLineEdit(sendGroup);
    m_memoEdit->setPlaceholderText(tr("Optional encrypted memo (hidden from pool & L1)"));
    sendLayout->addRow(tr("Encrypted Memo:"), m_memoEdit);

    m_sendBtn = new QPushButton(tr("Prove && Send Privately"), sendGroup);
    sendLayout->addRow(QString(), m_sendBtn);

    m_sendResultLabel = new QLabel(sendGroup);
    m_sendResultLabel->setWordWrap(true);
    m_sendResultLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
    sendLayout->addRow(tr("Transfer Digest:"), m_sendResultLabel);
    mainLayout->addWidget(sendGroup);

    // 5. Wallet Backup & Recovery Group
    auto* backupGroup = new QGroupBox(tr("Shielded Wallet Backup && Recovery (Encrypted .mcw + Recovery Code)"), content);
    auto* backupLayout = new QVBoxLayout(backupGroup);
    auto* backupNote = new QLabel(
        tr("Back up your Shielded keys separately from L1 wallet.dat (File -> Backup Wallet... backs up L1/QSB). "
           "Save an encrypted MCW1 backup file (.mcw) and/or write down your checksummed mscseed1... recovery code offline."),
        backupGroup);
    backupNote->setWordWrap(true);
    backupLayout->addWidget(backupNote);

    auto* backupBtnRow = new QHBoxLayout();
    m_backupMcwBtn = new QPushButton(tr("Backup Shielded Wallet (.mcw)..."), backupGroup);
    m_showRecoveryBtn = new QPushButton(tr("Show Recovery Code (mscseed1...)"), backupGroup);
    m_restoreFileBtn = new QPushButton(tr("Restore from .mcw..."), backupGroup);
    m_restoreCodeBtn = new QPushButton(tr("Restore from Recovery Code..."), backupGroup);
    backupBtnRow->addWidget(m_backupMcwBtn);
    backupBtnRow->addWidget(m_showRecoveryBtn);
    backupBtnRow->addWidget(m_restoreFileBtn);
    backupBtnRow->addWidget(m_restoreCodeBtn);
    backupBtnRow->addStretch();
    backupLayout->addLayout(backupBtnRow);
    mainLayout->addWidget(backupGroup);

    // 6. Auditor View Key Export Group
    auto* auditGroup = new QGroupBox(tr("Compliance — Read-Only Incoming Auditor View Key"), content);
    auto* auditLayout = new QVBoxLayout(auditGroup);
    auto* auditNote = new QLabel(
        tr("Exporting your incoming view key lets an auditor decrypt incoming shielded notes and memos "
           "without granting spend authority."),
        auditGroup);
    auditNote->setWordWrap(true);
    auditLayout->addWidget(auditNote);

    auto* auditBtnRow = new QHBoxLayout();
    m_exportAuditBtn = new QPushButton(tr("Export Read-Only Auditor View Key"), auditGroup);
    auditBtnRow->addWidget(m_exportAuditBtn);
    auditBtnRow->addStretch();
    auditLayout->addLayout(auditBtnRow);

    m_auditKeyDisplay = new QPlainTextEdit(auditGroup);
    m_auditKeyDisplay->setReadOnly(true);
    m_auditKeyDisplay->setMaximumHeight(80);
    m_auditKeyDisplay->setPlaceholderText(tr("Auditor view key JSON will appear here when requested..."));
    auditLayout->addWidget(m_auditKeyDisplay);
    mainLayout->addWidget(auditGroup);

    mainLayout->addStretch();
    scroll->setWidget(content);
    outerLayout->addWidget(scroll);

    connect(m_browseWalletFileBtn, &QPushButton::clicked, this, &ShieldedDialog::onBrowseWalletFileClicked);
    connect(m_startDaemonBtn, &QPushButton::clicked, this, &ShieldedDialog::onToggleDaemonClicked);
    connect(m_syncBtn, &QPushButton::clicked, this, &ShieldedDialog::onSyncClicked);
    connect(m_refreshBtn, &QPushButton::clicked, this, &ShieldedDialog::onRefreshClicked);
    connect(m_copyAddrBtn, &QPushButton::clicked, this, &ShieldedDialog::onCopyAddressClicked);
    connect(m_sendBtn, &QPushButton::clicked, this, &ShieldedDialog::onSendClicked);
    connect(m_backupMcwBtn, &QPushButton::clicked, this, &ShieldedDialog::onBackupWalletClicked);
    connect(m_showRecoveryBtn, &QPushButton::clicked, this, &ShieldedDialog::onShowRecoveryCodeClicked);
    connect(m_restoreFileBtn, &QPushButton::clicked, this, &ShieldedDialog::onRestoreFromFileClicked);
    connect(m_restoreCodeBtn, &QPushButton::clicked, this, &ShieldedDialog::onRestoreFromCodeClicked);
    connect(m_exportAuditBtn, &QPushButton::clicked, this, &ShieldedDialog::onExportAuditKeyClicked);

    connect(m_daemonProc, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this, [this](int code, QProcess::ExitStatus) {
        m_startDaemonBtn->setText(tr("Start Local Daemon"));
        setStatus(tr("Local mastercoin-shielded-wallet exited (code %1).").arg(code), code != 0);
    });
}

void ShieldedDialog::onBrowseWalletFileClicked()
{
    const QString path = QFileDialog::getSaveFileName(
        this,
        tr("Select or Create Encrypted Shielded Wallet (.mcw)"),
        QDir::home().filePath(QStringLiteral("mastercoin-shielded.mcw")),
        tr("Mastercoin Shielded Wallet (*.mcw);;All Files (*)"),
        nullptr,
        QFileDialog::DontConfirmOverwrite);
    if (!path.isEmpty()) {
        m_walletFileEdit->setText(path);
    }
}

void ShieldedDialog::onToggleDaemonClicked()
{
    if (m_daemonProc->state() != QProcess::NotRunning) {
        m_daemonProc->terminate();
        if (!m_daemonProc->waitForFinished(1500)) {
            m_daemonProc->kill();
        }
        m_startDaemonBtn->setText(tr("Start Local Daemon"));
        setStatus(tr("Stopped local mastercoin-shielded-wallet daemon."));
        return;
    }

    const QUrl base(m_urlEdit->text().trimmed());
    if (!isLocalhostUrl(base)) {
        setStatus(tr("Refused: Wallet Daemon URL must be http://127.0.0.1:<port>, localhost, or [::1]."), true);
        return;
    }
    const QString bin = findSiblingBinary(QStringLiteral("mastercoin-shielded-wallet"));
    if (bin.isEmpty()) {
        setStatus(tr("Could not find `mastercoin-shielded-wallet` next to Mastercoin-Qt or in PATH."), true);
        return;
    }

    QString token = m_tokenEdit->text().trimmed();
    if (token.isEmpty()) {
        token = generateLoopbackTokenHex();
        m_tokenEdit->setText(token);
    }

    const QString bindAddr = QStringLiteral("%1:%2").arg(base.host()).arg(base.port(18710));
    QStringList args{
        QStringLiteral("--bind"), bindAddr,
        QStringLiteral("--pool"), QStringLiteral("127.0.0.1:18700"),
        QStringLiteral("--token-hex"), token,
        QStringLiteral("--network"), activeShieldedNetworkName()
    };
    QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
    const QString walletFile = m_walletFileEdit->text().trimmed();
    if (!walletFile.isEmpty()) {
        bool okPass = false;
        const QString prompt = QFileInfo::exists(walletFile)
            ? tr("Enter passphrase to unlock existing encrypted wallet:\n%1").arg(walletFile)
            : tr("Choose a strong passphrase (min 8 chars) to encrypt new wallet:\n%1").arg(walletFile);
        const QString pass = QInputDialog::getText(
            this, tr("Shielded Wallet Passphrase"), prompt, QLineEdit::Password, QString(), &okPass);
        if (!okPass || pass.isEmpty()) {
            setStatus(tr("Cancelled starting local daemon (passphrase required for encrypted .mcw file)."), true);
            return;
        }
        if (!QFileInfo::exists(walletFile) && pass.size() < 8) {
            setStatus(tr("New encrypted wallet passphrase must be at least 8 characters."), true);
            return;
        }
        args << QStringLiteral("--wallet-file") << walletFile;
        // Pass passphrase via process environment (never in CLI argv / ps table).
        env.insert(QStringLiteral("MASTERCOIN_SHIELDED_PASSPHRASE"), pass);
    } else {
        env.remove(QStringLiteral("MASTERCOIN_SHIELDED_PASSPHRASE"));
    }

    m_daemonProc->setProcessEnvironment(env);
    m_daemonProc->start(bin, args);
    if (!m_daemonProc->waitForStarted(3000)) {
        setStatus(tr("Failed to start %1: %2").arg(bin, m_daemonProc->errorString()), true);
        return;
    }

    m_startDaemonBtn->setText(tr("Stop Local Daemon"));
    setStatus(tr("Started local mastercoin-shielded-wallet on %1 — connecting...").arg(bindAddr));
    QTimer::singleShot(600, this, &ShieldedDialog::onRefreshClicked);
}

bool ShieldedDialog::validateEndpoint(QUrl& baseOut, QString& tokenOut)
{
    baseOut = QUrl(m_urlEdit->text().trimmed());
    if (!isLocalhostUrl(baseOut)) {
        setStatus(tr("Refused: Wallet Daemon URL must be http://127.0.0.1:<port>, localhost, or [::1]."), true);
        return false;
    }
    tokenOut = m_tokenEdit->text().trimmed();
    if (tokenOut.isEmpty()) {
        setStatus(tr("Enter the Bearer token (--token-hex) or click Start Local Daemon."), true);
        return false;
    }
    return true;
}

void ShieldedDialog::setStatus(const QString& text, bool isError)
{
    m_statusLabel->setText(text);
    m_statusLabel->setStyleSheet(isError ? QStringLiteral("color: #c62828;") : QStringLiteral("color: #2e7d32;"));
}

void ShieldedDialog::onRefreshClicked()
{
    QUrl base;
    QString token;
    if (!validateEndpoint(base, token)) return;
    setStatus(tr("Refreshing address, status, and balances from %1...").arg(base.toString()));
    fetchStatus(base, token);
    fetchAddress(base, token);
    fetchBalances(base, token);
}

void ShieldedDialog::onSyncClicked()
{
    QUrl base;
    QString token;
    if (!validateEndpoint(base, token)) return;

    QUrl url = base;
    url.setPath(QStringLiteral("/wallet/sync"));
    QNetworkRequest req(url);
    req.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
    req.setRawHeader("Authorization", QStringLiteral("Bearer %1").arg(token).toUtf8());

    setStatus(tr("Syncing shielded notes from pool..."));
    QNetworkReply* reply = m_nam->post(req, QByteArray("{}"));
    attachTimeout(reply, kRequestTimeoutMs);
    connect(reply, &QNetworkReply::finished, this, [this, reply, base, token]() {
        const QByteArray data = reply->readAll();
        const auto err = reply->error();
        reply->deleteLater();
        if (err != QNetworkReply::NoError) {
            setStatus(tr("Sync failed: %1").arg(QString::fromUtf8(data.isEmpty() ? reply->errorString().toUtf8() : data)), true);
            return;
        }
        const QJsonObject obj = QJsonDocument::fromJson(data).object();
        const int newNotes = obj.value(QStringLiteral("new_notes")).toInt(0);
        setStatus(tr("Pool synced cleanly (+%1 new notes).").arg(newNotes));
        fetchAddress(base, token);
        fetchBalances(base, token);
    });
}

void ShieldedDialog::fetchAddress(const QUrl& base, const QString& token)
{
    QUrl url = base;
    url.setPath(QStringLiteral("/wallet/address"));
    QNetworkRequest req(url);
    req.setRawHeader("Authorization", QStringLiteral("Bearer %1").arg(token).toUtf8());

    QNetworkReply* reply = m_nam->get(req);
    attachTimeout(reply, kRequestTimeoutMs);
    connect(reply, &QNetworkReply::finished, this, [this, reply]() {
        const QByteArray data = reply->readAll();
        const auto err = reply->error();
        reply->deleteLater();
        if (err != QNetworkReply::NoError) {
            setStatus(tr("Address fetch failed: %1").arg(QString::fromUtf8(data.isEmpty() ? reply->errorString().toUtf8() : data)), true);
            return;
        }
        const QJsonObject obj = QJsonDocument::fromJson(data).object();
        QString unified = obj.value(QStringLiteral("address")).toString().trimmed();
        if (unified.isEmpty()) {
            QString encErr;
            encodeUnifiedAddress(
                obj.value(QStringLiteral("spend_pk")).toString(),
                obj.value(QStringLiteral("x25519_pk")).toString(),
                obj.value(QStringLiteral("mlkem768_ek")).toString(),
                unified,
                encErr,
                activeShieldedHrp());
        }
        m_lastUnifiedAddress = unified;
        m_addressDisplay->setPlainText(m_lastUnifiedAddress);
        m_copyAddrBtn->setEnabled(!m_lastUnifiedAddress.isEmpty());
    });
}

void ShieldedDialog::fetchBalances(const QUrl& base, const QString& token)
{
    QUrl url = base;
    url.setPath(QStringLiteral("/wallet/balance"));
    QNetworkRequest req(url);
    req.setRawHeader("Authorization", QStringLiteral("Bearer %1").arg(token).toUtf8());

    QNetworkReply* reply = m_nam->get(req);
    attachTimeout(reply, kRequestTimeoutMs);
    connect(reply, &QNetworkReply::finished, this, [this, reply]() {
        const QByteArray data = reply->readAll();
        const auto err = reply->error();
        reply->deleteLater();
        if (err != QNetworkReply::NoError) {
            setStatus(tr("Balance fetch failed: %1").arg(QString::fromUtf8(data.isEmpty() ? reply->errorString().toUtf8() : data)), true);
            return;
        }
        const QJsonObject obj = QJsonDocument::fromJson(data).object();
        const QJsonObject balances = obj.value(QStringLiteral("balances")).toObject();
        const int noteCount = obj.value(QStringLiteral("owned_note_count")).toInt(0);
        populateBalancesTable(balances, noteCount);
        setStatus(tr("Connected — %1 owned shielded notes.").arg(noteCount));
    });
}

void ShieldedDialog::populateBalancesTable(const QJsonObject& balancesObj, int noteCount)
{
    m_noteCountLabel->setText(tr("Owned shielded notes: %1").arg(noteCount));
    m_balancesTable->setRowCount(0);
    int row = 0;
    for (auto it = balancesObj.constBegin(); it != balancesObj.constEnd(); ++it) {
        m_balancesTable->insertRow(row);
        m_balancesTable->setItem(row, 0, new QTableWidgetItem(it.key()));
        const QString balStr = QString::number(static_cast<qulonglong>(it.value().toDouble()));
        m_balancesTable->setItem(row, 1, new QTableWidgetItem(balStr));
        ++row;
    }
}

void ShieldedDialog::onCopyAddressClicked()
{
    if (!m_lastUnifiedAddress.isEmpty()) {
        GUIUtil::setClipboard(m_lastUnifiedAddress);
        setStatus(tr("Unified shielded address (msc1...) copied to clipboard."));
    }
}

void ShieldedDialog::onSendClicked()
{
    QUrl base;
    QString token;
    if (!validateEndpoint(base, token)) return;

    QString spendPkHex, x25519PkHex, mlkem768EkHex, addrErr;
    if (!decodeRecipientAddress(
            m_recipientJsonEdit->toPlainText(),
            spendPkHex,
            x25519PkHex,
            mlkem768EkHex,
            addrErr,
            activeShieldedHrp())) {
        setStatus(addrErr, true);
        return;
    }
    bool okAmt = false;
    const qulonglong amount = m_amountEdit->text().trimmed().toULongLong(&okAmt);
    if (!okAmt || amount == 0 || amount > static_cast<qulonglong>(std::numeric_limits<qint64>::max())) {
        setStatus(tr("Enter a positive integer amount in base units."), true);
        return;
    }

    QJsonObject payload;
    payload.insert(QStringLiteral("spend_pk"), spendPkHex);
    payload.insert(QStringLiteral("x25519_pk"), x25519PkHex);
    payload.insert(QStringLiteral("mlkem768_ek"), mlkem768EkHex);
    payload.insert(QStringLiteral("asset_id"), m_assetIdSpin->value());
    payload.insert(QStringLiteral("amount"), static_cast<qint64>(amount));
    payload.insert(QStringLiteral("memo"), m_memoEdit->text());

    QUrl url = base;
    url.setPath(QStringLiteral("/wallet/send"));
    QNetworkRequest req(url);
    req.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
    req.setRawHeader("Authorization", QStringLiteral("Bearer %1").arg(token).toUtf8());

    setStatus(tr("Generating 64-bit Bulletproof + Triptych proof and submitting to pool..."));
    QNetworkReply* reply = m_nam->post(req, QJsonDocument(payload).toJson(QJsonDocument::Compact));
    attachTimeout(reply, 60000);
    connect(reply, &QNetworkReply::finished, this, [this, reply, base, token]() {
        const QByteArray data = reply->readAll();
        const auto err = reply->error();
        reply->deleteLater();
        if (err != QNetworkReply::NoError) {
            setStatus(tr("Private send failed: %1").arg(QString::fromUtf8(data.isEmpty() ? reply->errorString().toUtf8() : data)), true);
            return;
        }
        const QJsonObject obj = QJsonDocument::fromJson(data).object();
        const QString digest = obj.value(QStringLiteral("tx_digest")).toString();
        m_sendResultLabel->setText(digest.isEmpty() ? QString::fromUtf8(data) : digest);
        setStatus(tr("Private transfer accepted by shielded pool."));
        fetchBalances(base, token);
    });
}

void ShieldedDialog::onExportAuditKeyClicked()
{
    QUrl base;
    QString token;
    if (!validateEndpoint(base, token)) return;

    const auto confirm = QMessageBox::question(
        this,
        tr("Export Read-Only Auditor View Key"),
        tr("This exports your incoming view key (x25519_sk + mlkem768_dk) for read-only auditability.\n"
           "An auditor holding this key can view incoming shielded amounts and memos, but CANNOT spend funds.\n\n"
           "Continue?"),
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);
    if (confirm != QMessageBox::Yes) return;

    QUrl url = base;
    url.setPath(QStringLiteral("/wallet/audit-key"));
    QNetworkRequest req(url);
    req.setRawHeader("Authorization", QStringLiteral("Bearer %1").arg(token).toUtf8());

    QNetworkReply* reply = m_nam->get(req);
    attachTimeout(reply, kRequestTimeoutMs);
    connect(reply, &QNetworkReply::finished, this, [this, reply]() {
        const QByteArray data = reply->readAll();
        const auto err = reply->error();
        reply->deleteLater();
        if (err != QNetworkReply::NoError) {
            setStatus(tr("Audit key export failed: %1").arg(QString::fromUtf8(data.isEmpty() ? reply->errorString().toUtf8() : data)), true);
            return;
        }
        m_auditKeyDisplay->setPlainText(QString::fromUtf8(data));
        setStatus(tr("Read-only auditor view key exported."));
    });
}

void ShieldedDialog::fetchStatus(const QUrl& base, const QString& token)
{
    QUrl url = base;
    url.setPath(QStringLiteral("/wallet/status"));
    QNetworkRequest req(url);
    req.setRawHeader("Authorization", QStringLiteral("Bearer %1").arg(token).toUtf8());

    QNetworkReply* reply = m_nam->get(req);
    attachTimeout(reply, kRequestTimeoutMs);
    connect(reply, &QNetworkReply::finished, this, [this, reply]() {
        const QByteArray data = reply->readAll();
        const auto err = reply->error();
        reply->deleteLater();
        if (err != QNetworkReply::NoError) {
            m_backupStatusLabel->setText(tr("Persistence status unavailable (upgrade mastercoin-shielded-wallet if older build)."));
            m_backupStatusLabel->setStyleSheet(QStringLiteral("color: #b26a00;"));
            return;
        }
        const QJsonObject obj = QJsonDocument::fromJson(data).object();
        const bool persistent = obj.value(QStringLiteral("persistent")).toBool(false);
        const QString wf = obj.value(QStringLiteral("wallet_file")).toString();
        const QString fp = obj.value(QStringLiteral("seed_fingerprint")).toString();
        if (persistent) {
            m_backupStatusLabel->setText(
                tr("Encrypted & Persistent (%1) · Seed fingerprint: %2 — keep an offline backup copy too.")
                    .arg(wf.isEmpty() ? QStringLiteral(".mcw") : wf, fp));
            m_backupStatusLabel->setStyleSheet(QStringLiteral("color: #2e7d32; font-weight: bold;"));
        } else {
            m_backupStatusLabel->setText(
                tr("WARNING: Ephemeral in-memory shielded wallet (fingerprint %1) — restarting will wipe keys unless you click Backup Shielded Wallet (.mcw) or save your Recovery Code!")
                    .arg(fp));
            m_backupStatusLabel->setStyleSheet(QStringLiteral("color: #c62828; font-weight: bold;"));
        }
    });
}

void ShieldedDialog::onBackupWalletClicked()
{
    QUrl base;
    QString token;
    if (!validateEndpoint(base, token)) return;

    bool ok1 = false;
    const QString pass1 = QInputDialog::getText(
        this,
        tr("Encrypt Shielded Wallet Backup (.mcw)"),
        tr("Enter a strong passphrase (min 8 characters) to encrypt your MCW1 backup file:"),
        QLineEdit::Password,
        QString(),
        &ok1);
    if (!ok1) return;
    if (pass1.size() < 8) {
        setStatus(tr("Backup passphrase must be at least 8 characters."), true);
        return;
    }

    bool ok2 = false;
    const QString pass2 = QInputDialog::getText(
        this,
        tr("Confirm Backup Passphrase"),
        tr("Re-enter the backup passphrase to confirm:"),
        QLineEdit::Password,
        QString(),
        &ok2);
    if (!ok2) return;
    if (pass1 != pass2) {
        setStatus(tr("Backup passphrases do not match."), true);
        return;
    }

    QJsonObject payload;
    payload.insert(QStringLiteral("passphrase"), pass1);
    payload.insert(QStringLiteral("confirm"), true);

    QUrl url = base;
    url.setPath(QStringLiteral("/wallet/backup"));
    QNetworkRequest req(url);
    req.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
    req.setRawHeader("Authorization", QStringLiteral("Bearer %1").arg(token).toUtf8());

    setStatus(tr("Encrypting MCW1 shielded wallet backup (100,000-round SHA3-256 KDF)..."));
    QNetworkReply* reply = m_nam->post(req, QJsonDocument(payload).toJson(QJsonDocument::Compact));
    attachTimeout(reply, 30000);
    connect(reply, &QNetworkReply::finished, this, [this, reply]() {
        const QByteArray data = reply->readAll();
        const auto err = reply->error();
        reply->deleteLater();
        if (err != QNetworkReply::NoError) {
            setStatus(tr("Shielded wallet backup failed: %1").arg(QString::fromUtf8(data.isEmpty() ? reply->errorString().toUtf8() : data)), true);
            return;
        }
        const QJsonObject obj = QJsonDocument::fromJson(data).object();
        const QByteArray rawMcw = QByteArray::fromBase64(obj.value(QStringLiteral("mcw_base64")).toString().toLatin1());
        if (rawMcw.size() < 91 || !rawMcw.startsWith("MCW1")) {
            setStatus(tr("Backup response did not contain a valid MCW1 payload."), true);
            return;
        }
        const QString suggested = obj.value(QStringLiteral("filename")).toString(QStringLiteral("mastercoin-shielded-backup.mcw"));
        const QString savePath = QFileDialog::getSaveFileName(
            this,
            tr("Save Encrypted Shielded Wallet Backup"),
            QDir::home().filePath(suggested),
            tr("Mastercoin Shielded Wallet (*.mcw);;All Files (*)"));
        if (savePath.isEmpty()) {
            setStatus(tr("Shielded backup save cancelled."), true);
            return;
        }
        QSaveFile out(savePath);
        if (!out.open(QIODevice::WriteOnly)) {
            setStatus(tr("Failed to open %1 for writing: %2").arg(savePath, out.errorString()), true);
            return;
        }
        out.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
        if (out.write(rawMcw) != rawMcw.size() || !out.commit()) {
            setStatus(tr("Failed to write encrypted backup to %1.").arg(savePath), true);
            return;
        }
        QFile::setPermissions(savePath, QFileDevice::ReadOwner | QFileDevice::WriteOwner);
        const QString fp = obj.value(QStringLiteral("seed_fingerprint")).toString();
        const QString sha = obj.value(QStringLiteral("sha256")).toString();
        setStatus(tr("Saved encrypted MCW1 backup (%1 bytes, fingerprint %2) to %3.")
                      .arg(rawMcw.size())
                      .arg(fp, savePath));
        QMessageBox::information(
            this,
            tr("Shielded Backup Saved"),
            tr("Encrypted MCW1 backup saved to:\n%1\n\nSeed Fingerprint: %2\nSHA-256: %3\n\nStore this file and remember your passphrase offline.")
                .arg(savePath, fp, sha));
    });
}

void ShieldedDialog::onShowRecoveryCodeClicked()
{
    QUrl base;
    QString token;
    if (!validateEndpoint(base, token)) return;

    const auto confirm = QMessageBox::warning(
        this,
        tr("Reveal Private Shielded Recovery Code"),
        tr("WARNING: Anyone who sees your Recovery Code (mscseed1...) or 256-bit hex seed can spend ALL your shielded funds.\n\n"
           "Make sure nobody is looking at your screen and store it offline.\n\nReveal now?"),
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);
    if (confirm != QMessageBox::Yes) return;

    QJsonObject payload;
    payload.insert(QStringLiteral("confirm_reveal_secret"), true);

    QUrl url = base;
    url.setPath(QStringLiteral("/wallet/export-seed"));
    QNetworkRequest req(url);
    req.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
    req.setRawHeader("Authorization", QStringLiteral("Bearer %1").arg(token).toUtf8());

    QNetworkReply* reply = m_nam->post(req, QJsonDocument(payload).toJson(QJsonDocument::Compact));
    attachTimeout(reply, kRequestTimeoutMs);
    connect(reply, &QNetworkReply::finished, this, [this, reply]() {
        const QByteArray data = reply->readAll();
        const auto err = reply->error();
        reply->deleteLater();
        if (err != QNetworkReply::NoError) {
            setStatus(tr("Export recovery code failed: %1").arg(QString::fromUtf8(data.isEmpty() ? reply->errorString().toUtf8() : data)), true);
            return;
        }
        const QJsonObject obj = QJsonDocument::fromJson(data).object();
        const QString code = obj.value(QStringLiteral("recovery_code")).toString();
        const QString seedHex = obj.value(QStringLiteral("seed_hex")).toString();
        const QString fp = obj.value(QStringLiteral("seed_fingerprint")).toString();
        if (code.isEmpty()) {
            setStatus(tr("Daemon did not return a recovery code."), true);
            return;
        }
        QMessageBox box(this);
        box.setIcon(QMessageBox::Warning);
        box.setWindowTitle(tr("Private Shielded Recovery Code (Keep Offline!)"));
        box.setText(tr("Write down this checksummed Recovery Code and store it offline (Seed Fingerprint: %1):").arg(fp));
        box.setInformativeText(tr("Recovery Code:\n%1\n\n256-bit Hex Seed:\n%2").arg(code, seedHex));
        box.setTextInteractionFlags(Qt::TextSelectableByMouse);
        QPushButton* copyBtn = box.addButton(tr("Copy Recovery Code"), QMessageBox::ActionRole);
        box.addButton(QMessageBox::Close);
        box.exec();
        if (box.clickedButton() == copyBtn) {
            GUIUtil::setClipboard(code);
            setStatus(tr("Copied mscseed1... recovery code to clipboard — clear clipboard after saving offline!"));
        }
    });
}

void ShieldedDialog::onRestoreFromFileClicked()
{
    QUrl base;
    QString token;
    if (!validateEndpoint(base, token)) return;

    const QString openPath = QFileDialog::getOpenFileName(
        this,
        tr("Select Encrypted Shielded Backup (.mcw)"),
        QDir::homePath(),
        tr("Mastercoin Shielded Wallet (*.mcw);;All Files (*)"));
    if (openPath.isEmpty()) return;

    QFile f(openPath);
    if (f.size() <= 0 || f.size() > 65536) {
        setStatus(tr("Invalid .mcw backup file size (must be 1..65536 bytes)."), true);
        return;
    }
    if (!f.open(QIODevice::ReadOnly)) {
        setStatus(tr("Failed to read %1: %2").arg(openPath, f.errorString()), true);
        return;
    }
    const QByteArray raw = f.readAll();
    f.close();

    bool okPass = false;
    const QString pass = QInputDialog::getText(
        this,
        tr("Decrypt Shielded Backup"),
        tr("Enter the passphrase used to encrypt %1:").arg(QFileInfo(openPath).fileName()),
        QLineEdit::Password,
        QString(),
        &okPass);
    if (!okPass || pass.isEmpty()) return;

    const auto confirm = QMessageBox::warning(
        this,
        tr("Confirm Shielded Wallet Restore"),
        tr("This will overwrite the active shielded keys in your local daemon with the keys from %1.\n\nContinue?")
            .arg(QFileInfo(openPath).fileName()),
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);
    if (confirm != QMessageBox::Yes) return;

    QJsonObject payload;
    payload.insert(QStringLiteral("mcw_base64"), QString::fromLatin1(raw.toBase64()));
    payload.insert(QStringLiteral("passphrase"), pass);
    payload.insert(QStringLiteral("confirm_overwrite"), true);

    QUrl url = base;
    url.setPath(QStringLiteral("/wallet/restore"));
    QNetworkRequest req(url);
    req.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
    req.setRawHeader("Authorization", QStringLiteral("Bearer %1").arg(token).toUtf8());

    setStatus(tr("Decrypting and restoring shielded wallet from .mcw..."));
    QNetworkReply* reply = m_nam->post(req, QJsonDocument(payload).toJson(QJsonDocument::Compact));
    attachTimeout(reply, 30000);
    connect(reply, &QNetworkReply::finished, this, [this, reply]() {
        const QByteArray data = reply->readAll();
        const auto err = reply->error();
        reply->deleteLater();
        if (err != QNetworkReply::NoError) {
            setStatus(tr("Shielded wallet restore failed: %1").arg(QString::fromUtf8(data.isEmpty() ? reply->errorString().toUtf8() : data)), true);
            return;
        }
        const QJsonObject obj = QJsonDocument::fromJson(data).object();
        const QString fp = obj.value(QStringLiteral("seed_fingerprint")).toString();
        setStatus(tr("Shielded wallet restored (fingerprint %1) — refreshing & syncing...").arg(fp));
        onRefreshClicked();
        onSyncClicked();
    });
}

void ShieldedDialog::onRestoreFromCodeClicked()
{
    QUrl base;
    QString token;
    if (!validateEndpoint(base, token)) return;

    bool okCode = false;
    const QString input = QInputDialog::getText(
        this,
        tr("Restore Shielded Wallet from Recovery Code"),
        tr("Paste your checksummed Recovery Code (mscseed1...) or 64-hex seed:"),
        QLineEdit::Password,
        QString(),
        &okCode).trimmed();
    if (!okCode || input.isEmpty()) return;

    const auto confirm = QMessageBox::warning(
        this,
        tr("Confirm Shielded Wallet Restore"),
        tr("This will overwrite the active shielded keys in your local daemon with the keys derived from this Recovery Code.\n\nContinue?"),
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);
    if (confirm != QMessageBox::Yes) return;

    QJsonObject payload;
    if (input.toLower().startsWith(QStringLiteral("mscseed1"))) {
        payload.insert(QStringLiteral("recovery_code"), input);
    } else {
        payload.insert(QStringLiteral("seed_hex"), input);
    }
    payload.insert(QStringLiteral("confirm_overwrite"), true);

    QUrl url = base;
    url.setPath(QStringLiteral("/wallet/restore"));
    QNetworkRequest req(url);
    req.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
    req.setRawHeader("Authorization", QStringLiteral("Bearer %1").arg(token).toUtf8());

    setStatus(tr("Restoring shielded wallet from recovery code..."));
    QNetworkReply* reply = m_nam->post(req, QJsonDocument(payload).toJson(QJsonDocument::Compact));
    attachTimeout(reply, kRequestTimeoutMs);
    connect(reply, &QNetworkReply::finished, this, [this, reply]() {
        const QByteArray data = reply->readAll();
        const auto err = reply->error();
        reply->deleteLater();
        if (err != QNetworkReply::NoError) {
            setStatus(tr("Recovery code restore failed: %1").arg(QString::fromUtf8(data.isEmpty() ? reply->errorString().toUtf8() : data)), true);
            return;
        }
        const QJsonObject obj = QJsonDocument::fromJson(data).object();
        const QString fp = obj.value(QStringLiteral("seed_fingerprint")).toString();
        setStatus(tr("Shielded wallet restored from Recovery Code (fingerprint %1) — refreshing & syncing...").arg(fp));
        onRefreshClicked();
        onSyncClicked();
    });
}
