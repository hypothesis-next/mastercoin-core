// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/shieldeddialog.h>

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

namespace {
constexpr int kRequestTimeoutMs = 15000;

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
    auto* addrGroup = new QGroupBox(tr("Receiving Shielded Address (Hybrid Post-Quantum)"), content);
    auto* addrLayout = new QVBoxLayout(addrGroup);
    m_addressDisplay = new QPlainTextEdit(addrGroup);
    m_addressDisplay->setReadOnly(true);
    m_addressDisplay->setMaximumHeight(90);
    m_addressDisplay->setPlaceholderText(tr("Click Refresh to load your spend_pk / x25519_pk / mlkem768_ek address JSON..."));
    addrLayout->addWidget(m_addressDisplay);

    auto* addrBtnRow = new QHBoxLayout();
    m_copyAddrBtn = new QPushButton(tr("Copy Address JSON"), addrGroup);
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
    m_recipientJsonEdit->setMaximumHeight(80);
    m_recipientJsonEdit->setPlaceholderText(tr("Paste recipient address JSON: {\"spend_pk\":\"...\",\"x25519_pk\":\"...\",\"mlkem768_ek\":\"...\"}"));
    sendLayout->addRow(tr("Recipient Address JSON:"), m_recipientJsonEdit);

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
        m_lastAddressJson = QString::fromUtf8(data);
        m_addressDisplay->setPlainText(m_lastAddressJson);
        m_copyAddrBtn->setEnabled(!m_lastAddressJson.isEmpty());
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
    if (!m_lastAddressJson.isEmpty()) {
        QApplication::clipboard()->setText(m_lastAddressJson);
        setStatus(tr("Shielded address JSON copied to clipboard."));
    }
}

void ShieldedDialog::onSendClicked()
{
    QUrl base;
    QString token;
    if (!validateEndpoint(base, token)) return;

    const QJsonDocument recipDoc = QJsonDocument::fromJson(m_recipientJsonEdit->toPlainText().trimmed().toUtf8());
    if (!recipDoc.isObject()) {
        setStatus(tr("Invalid recipient address JSON (expected spend_pk, x25519_pk, mlkem768_ek)."), true);
        return;
    }
    const QJsonObject recip = recipDoc.object();
    bool okAmt = false;
    const qulonglong amount = m_amountEdit->text().trimmed().toULongLong(&okAmt);
    if (!okAmt || amount == 0) {
        setStatus(tr("Enter a positive integer amount in base units."), true);
        return;
    }

    QJsonObject payload;
    payload.insert(QStringLiteral("spend_pk"), recip.value(QStringLiteral("spend_pk")).toString());
    payload.insert(QStringLiteral("x25519_pk"), recip.value(QStringLiteral("x25519_pk")).toString());
    payload.insert(QStringLiteral("mlkem768_ek"), recip.value(QStringLiteral("mlkem768_ek")).toString());
    payload.insert(QStringLiteral("asset_id"), m_assetIdSpin->value());
    payload.insert(QStringLiteral("amount"), static_cast<double>(amount));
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
