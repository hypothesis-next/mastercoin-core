// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/shieldeddialog.h>

#include <hash.h>
#include <qt/guiutil.h>
#include <util/strencodings.h>

#include <QApplication>
#include <QClipboard>
#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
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
#include <QPushButton>
#include <QRandomGenerator>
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

std::array<unsigned char, 4> computeShieldedAddrChecksum(const std::vector<unsigned char>& payload)
{
    static constexpr char kDomain[] = "Mastercoin:ShieldedAddr:v1:";
    CHash256 hasher;
    hasher.Write(MakeUCharSpan(std::string(kDomain)));
    hasher.Write(payload);
    unsigned char digest[CHash256::OUTPUT_SIZE];
    hasher.Finalize(digest);
    return {digest[0], digest[1], digest[2], digest[3]};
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
                                          QString& errOut)
{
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

    const auto cksum = computeShieldedAddrChecksum(payload);
    payload.insert(payload.end(), cksum.begin(), cksum.end());

    std::vector<unsigned char> five_bit;
    five_bit.reserve((payload.size() * 8 + 4) / 5);
    ConvertBits<8, 5, true>([&](unsigned char v) { five_bit.push_back(v); }, payload.begin(), payload.end());
    std::string encoded = "mscs1";
    encoded.reserve(5 + five_bit.size());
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
                                            QString& errOut)
{
    const QString trimmed = input.trimmed();
    if (trimmed.isEmpty()) {
        errOut = QObject::tr("Enter a recipient shielded address (mscs1...).");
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
        if (!encodeUnifiedAddress(spHex, xpHex, ekHex, probe, errOut)) {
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
    if (lower.rfind("mscs1", 0) != 0 || lower.size() <= 5) {
        errOut = QObject::tr("Shielded address must start with 'mscs1...'.");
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
    five_bit.reserve(lower.size() - 5);
    for (size_t i = 5; i < lower.size(); ++i) {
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
    const auto expectedCksum = computeShieldedAddrChecksum(payload);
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
    mainLayout->addWidget(connGroup);

    // 2. Hybrid PQ Shielded Address Group
    auto* addrGroup = new QGroupBox(tr("Receiving Shielded Address (Hybrid Post-Quantum mscs1...)"), content);
    auto* addrLayout = new QVBoxLayout(addrGroup);
    m_addressDisplay = new QPlainTextEdit(addrGroup);
    m_addressDisplay->setReadOnly(true);
    m_addressDisplay->setMaximumHeight(90);
    m_addressDisplay->setPlaceholderText(tr("Click Refresh to load your unified mscs1... Hybrid PQ shielded address..."));
    addrLayout->addWidget(m_addressDisplay);

    auto* addrBtnRow = new QHBoxLayout();
    m_copyAddrBtn = new QPushButton(tr("Copy Shielded Address (mscs1...)"), addrGroup);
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
    m_recipientJsonEdit->setPlaceholderText(tr("Paste recipient's unified shielded address (mscs1...)"));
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

    // 5. Auditor View Key Export Group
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

    connect(m_startDaemonBtn, &QPushButton::clicked, this, &ShieldedDialog::onToggleDaemonClicked);
    connect(m_syncBtn, &QPushButton::clicked, this, &ShieldedDialog::onSyncClicked);
    connect(m_refreshBtn, &QPushButton::clicked, this, &ShieldedDialog::onRefreshClicked);
    connect(m_copyAddrBtn, &QPushButton::clicked, this, &ShieldedDialog::onCopyAddressClicked);
    connect(m_sendBtn, &QPushButton::clicked, this, &ShieldedDialog::onSendClicked);
    connect(m_exportAuditBtn, &QPushButton::clicked, this, &ShieldedDialog::onExportAuditKeyClicked);

    connect(m_daemonProc, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this, [this](int code, QProcess::ExitStatus) {
        m_startDaemonBtn->setText(tr("Start Local Daemon"));
        setStatus(tr("Local mastercoin-shielded-wallet exited (code %1).").arg(code), code != 0);
    });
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
    const QStringList args{
        QStringLiteral("--bind"), bindAddr,
        QStringLiteral("--pool"), QStringLiteral("127.0.0.1:18700"),
        QStringLiteral("--token-hex"), token
    };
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
    setStatus(tr("Refreshing address and balances from %1...").arg(base.toString()));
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
                encErr);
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
        setStatus(tr("Unified shielded address (mscs1...) copied to clipboard."));
    }
}

void ShieldedDialog::onSendClicked()
{
    QUrl base;
    QString token;
    if (!validateEndpoint(base, token)) return;

    QString spendPkHex, x25519PkHex, mlkem768EkHex, addrErr;
    if (!decodeRecipientAddress(m_recipientJsonEdit->toPlainText(), spendPkHex, x25519PkHex, mlkem768EkHex, addrErr)) {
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
