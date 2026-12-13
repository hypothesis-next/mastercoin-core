// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/commercedialog.h>

#include <QComboBox>
#include <QDesktopServices>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollArea>
#include <QSpinBox>
#include <QTimer>
#include <QUrlQuery>
#include <QVBoxLayout>

namespace {
constexpr int kSponsorTimeoutMs = 15000;

void attachTimeout(QNetworkReply* reply, int timeoutMs)
{
    QTimer::singleShot(timeoutMs, reply, [reply]() {
        if (reply->isRunning()) reply->abort();
    });
}
} // namespace

bool CommerceDialog::isLocalhostUrl(const QUrl& url)
{
    if (!url.isValid()) return false;
    const QString scheme = url.scheme().toLower();
    if (scheme != QStringLiteral("http")) return false;
    const QString host = url.host().toLower();
    return host == QStringLiteral("127.0.0.1") ||
           host == QStringLiteral("localhost") ||
           host == QStringLiteral("::1");
}

CommerceDialog::CommerceDialog(QWidget* parent)
    : QWidget(parent),
      m_nam(new QNetworkAccessManager(this))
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
        tr("<b>Mastercoin Commerce &amp; Gasless Swap</b> — Fee Sponsor, 128-bit MetaDEx Quote Simulator, and 2-of-3 Escrow"),
        content);
    titleLabel->setWordWrap(true);
    mainLayout->addWidget(titleLabel);

    // 1. Sponsor Daemon Connection
    auto* connGroup = new QGroupBox(tr("Local Sponsor Relay Daemon (Loopback Only)"), content);
    auto* connLayout = new QFormLayout(connGroup);

    m_urlEdit = new QLineEdit(QStringLiteral("http://127.0.0.1:8090"), connGroup);
    connLayout->addRow(tr("Sponsor Relay URL:"), m_urlEdit);

    auto* btnRow = new QHBoxLayout();
    m_refreshBtn = new QPushButton(tr("Refresh Status"), connGroup);
    m_openWebUiBtn = new QPushButton(tr("Open Full Commerce Web UI"), connGroup);
    btnRow->addWidget(m_refreshBtn);
    btnRow->addWidget(m_openWebUiBtn);
    btnRow->addStretch();
    connLayout->addRow(QString(), btnRow);

    m_statusLabel = new QLabel(tr("Idle — start `mastercoin-sponsor` locally and click Refresh Status."), connGroup);
    m_statusLabel->setWordWrap(true);
    connLayout->addRow(tr("Status:"), m_statusLabel);

    m_sponsorSummary = new QPlainTextEdit(connGroup);
    m_sponsorSummary->setReadOnly(true);
    m_sponsorSummary->setMaximumHeight(110);
    m_sponsorSummary->setPlaceholderText(tr("Sponsor pool UTXOs, fee rate, whitelisted properties, and live community dollar stats..."));
    connLayout->addRow(tr("Relay Summary:"), m_sponsorSummary);
    mainLayout->addWidget(connGroup);

    // 2. Gasless MetaDEx 128-bit Quote Simulator
    auto* quoteGroup = new QGroupBox(tr("MetaDEx 128-bit Swap Quote Simulator"), content);
    auto* quoteLayout = new QFormLayout(quoteGroup);

    m_sellPropSpin = new QSpinBox(quoteGroup);
    m_sellPropSpin->setRange(1, 2147483647);
    m_sellPropSpin->setValue(3);
    quoteLayout->addRow(tr("Sell Property ID:"), m_sellPropSpin);

    m_buyPropSpin = new QSpinBox(quoteGroup);
    m_buyPropSpin->setRange(1, 2147483647);
    m_buyPropSpin->setValue(1);
    quoteLayout->addRow(tr("Buy Property ID:"), m_buyPropSpin);

    m_sellAmtEdit = new QLineEdit(QStringLiteral("100000000"), quoteGroup);
    quoteLayout->addRow(tr("Sell Amount (base units):"), m_sellAmtEdit);

    m_quoteBtn = new QPushButton(tr("Simulate Quote"), quoteGroup);
    quoteLayout->addRow(QString(), m_quoteBtn);

    m_quoteResult = new QPlainTextEdit(quoteGroup);
    m_quoteResult->setReadOnly(true);
    m_quoteResult->setMaximumHeight(100);
    m_quoteResult->setPlaceholderText(tr("Simulated fill, effective rate, and orderbook depth will appear here..."));
    quoteLayout->addRow(tr("Quote Output:"), m_quoteResult);
    mainLayout->addWidget(quoteGroup);

    // 3. 2-of-3 Escrow Draft Builder
    auto* escrowGroup = new QGroupBox(tr("2-of-3 Escrow Draft Builder (Convention Variant)"), content);
    auto* escrowLayout = new QFormLayout(escrowGroup);

    m_escrowPropSpin = new QSpinBox(escrowGroup);
    m_escrowPropSpin->setRange(1, 2147483647);
    m_escrowPropSpin->setValue(3);
    escrowLayout->addRow(tr("Property ID:"), m_escrowPropSpin);

    m_escrowAmtEdit = new QLineEdit(QStringLiteral("50000000"), escrowGroup);
    escrowLayout->addRow(tr("Amount (base units):"), m_escrowAmtEdit);

    m_buyerPkEdit = new QLineEdit(escrowGroup);
    m_buyerPkEdit->setPlaceholderText(tr("33-byte compressed hex pubkey"));
    escrowLayout->addRow(tr("Buyer Pubkey:"), m_buyerPkEdit);

    m_sellerPkEdit = new QLineEdit(escrowGroup);
    m_sellerPkEdit->setPlaceholderText(tr("33-byte compressed hex pubkey"));
    escrowLayout->addRow(tr("Seller Pubkey:"), m_sellerPkEdit);

    m_agentPkEdit = new QLineEdit(escrowGroup);
    m_agentPkEdit->setPlaceholderText(tr("33-byte compressed hex pubkey"));
    escrowLayout->addRow(tr("Escrow Agent Pubkey:"), m_agentPkEdit);

    m_escrowModeCombo = new QComboBox(escrowGroup);
    m_escrowModeCombo->addItems({QStringLiteral("release"), QStringLiteral("refund"), QStringLiteral("split")});
    escrowLayout->addRow(tr("Resolution Mode:"), m_escrowModeCombo);

    m_draftEscrowBtn = new QPushButton(tr("Build Unsigned Escrow Draft"), escrowGroup);
    escrowLayout->addRow(QString(), m_draftEscrowBtn);

    m_escrowResult = new QPlainTextEdit(escrowGroup);
    m_escrowResult->setReadOnly(true);
    m_escrowResult->setMaximumHeight(100);
    m_escrowResult->setPlaceholderText(tr("Unsigned 2-of-3 escrow settlement draft JSON will appear here..."));
    escrowLayout->addRow(tr("Escrow Draft:"), m_escrowResult);
    mainLayout->addWidget(escrowGroup);

    mainLayout->addStretch();
    scroll->setWidget(content);
    outerLayout->addWidget(scroll);

    connect(m_refreshBtn, &QPushButton::clicked, this, &CommerceDialog::onRefreshStatusClicked);
    connect(m_openWebUiBtn, &QPushButton::clicked, this, &CommerceDialog::onOpenWebUiClicked);
    connect(m_quoteBtn, &QPushButton::clicked, this, &CommerceDialog::onSimulateQuoteClicked);
    connect(m_draftEscrowBtn, &QPushButton::clicked, this, &CommerceDialog::onDraftEscrowClicked);
}

bool CommerceDialog::validateEndpoint(QUrl& baseOut)
{
    baseOut = QUrl(m_urlEdit->text().trimmed());
    if (!isLocalhostUrl(baseOut)) {
        setStatus(tr("Refused: Sponsor Relay URL must be http://127.0.0.1:<port>, localhost, or [::1]."), true);
        return false;
    }
    return true;
}

void CommerceDialog::setStatus(const QString& text, bool isError)
{
    m_statusLabel->setText(text);
    m_statusLabel->setStyleSheet(isError ? QStringLiteral("color: #c62828;") : QStringLiteral("color: #2e7d32;"));
}

void CommerceDialog::onRefreshStatusClicked()
{
    QUrl base;
    if (!validateEndpoint(base)) return;

    QUrl url = base;
    url.setPath(QStringLiteral("/api/v1/status"));
    QNetworkRequest req(url);
    setStatus(tr("Querying %1...").arg(url.toString()));
    QNetworkReply* reply = m_nam->get(req);
    attachTimeout(reply, kSponsorTimeoutMs);
    connect(reply, &QNetworkReply::finished, this, [this, reply]() {
        const QByteArray data = reply->readAll();
        const auto err = reply->error();
        reply->deleteLater();
        if (err != QNetworkReply::NoError) {
            setStatus(tr("Status request failed: %1").arg(QString::fromUtf8(data.isEmpty() ? reply->errorString().toUtf8() : data)), true);
            return;
        }
        const QJsonDocument doc = QJsonDocument::fromJson(data);
        m_sponsorSummary->setPlainText(QString::fromUtf8(doc.toJson(QJsonDocument::Indented)));
        setStatus(tr("Connected to local mastercoin-sponsor relay."));
    });
}

void CommerceDialog::onOpenWebUiClicked()
{
    QUrl base;
    if (!validateEndpoint(base)) return;
    QDesktopServices::openUrl(base);
}

void CommerceDialog::onSimulateQuoteClicked()
{
    QUrl base;
    if (!validateEndpoint(base)) return;

    bool okAmt = false;
    const qulonglong sellAmt = m_sellAmtEdit->text().trimmed().toULongLong(&okAmt);
    if (!okAmt || sellAmt == 0) {
        setStatus(tr("Enter a positive integer sell amount in base units."), true);
        return;
    }

    QUrl url = base;
    url.setPath(QStringLiteral("/api/v1/dex/quote"));
    QUrlQuery q;
    q.addQueryItem(QStringLiteral("sell_property"), QString::number(m_sellPropSpin->value()));
    q.addQueryItem(QStringLiteral("buy_property"), QString::number(m_buyPropSpin->value()));
    q.addQueryItem(QStringLiteral("sell_amount"), QString::number(sellAmt));
    url.setQuery(q);

    QNetworkRequest req(url);

    setStatus(tr("Simulating 128-bit MetaDEx quote..."));
    QNetworkReply* reply = m_nam->get(req);
    attachTimeout(reply, kSponsorTimeoutMs);
    connect(reply, &QNetworkReply::finished, this, [this, reply]() {
        const QByteArray data = reply->readAll();
        const auto err = reply->error();
        reply->deleteLater();
        if (err != QNetworkReply::NoError) {
            setStatus(tr("Quote failed: %1").arg(QString::fromUtf8(data.isEmpty() ? reply->errorString().toUtf8() : data)), true);
            return;
        }
        const QJsonDocument doc = QJsonDocument::fromJson(data);
        m_quoteResult->setPlainText(QString::fromUtf8(doc.toJson(QJsonDocument::Indented)));
        setStatus(tr("MetaDEx quote received."));
    });
}

void CommerceDialog::onDraftEscrowClicked()
{
    QUrl base;
    if (!validateEndpoint(base)) return;

    bool okAmt = false;
    const qulonglong amt = m_escrowAmtEdit->text().trimmed().toULongLong(&okAmt);
    if (!okAmt || amt == 0) {
        setStatus(tr("Enter a positive integer escrow amount."), true);
        return;
    }

    QJsonObject payload;
    payload.insert(QStringLiteral("topology"), QStringLiteral("2of3"));
    payload.insert(QStringLiteral("property_id"), m_escrowPropSpin->value());
    payload.insert(QStringLiteral("amount"), static_cast<double>(amt));
    payload.insert(QStringLiteral("buyer_pubkey"), m_buyerPkEdit->text().trimmed());
    payload.insert(QStringLiteral("seller_pubkey"), m_sellerPkEdit->text().trimmed());
    payload.insert(QStringLiteral("agent_pubkey"), m_agentPkEdit->text().trimmed());
    payload.insert(QStringLiteral("mode"), m_escrowModeCombo->currentText());

    QUrl url = base;
    url.setPath(QStringLiteral("/api/v1/escrow/draft"));
    QNetworkRequest req(url);
    req.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));

    setStatus(tr("Building unsigned 2-of-3 escrow draft..."));
    QNetworkReply* reply = m_nam->post(req, QJsonDocument(payload).toJson(QJsonDocument::Compact));
    attachTimeout(reply, kSponsorTimeoutMs);
    connect(reply, &QNetworkReply::finished, this, [this, reply]() {
        const QByteArray data = reply->readAll();
        const auto err = reply->error();
        reply->deleteLater();
        if (err != QNetworkReply::NoError) {
            setStatus(tr("Escrow draft failed: %1").arg(QString::fromUtf8(data.isEmpty() ? reply->errorString().toUtf8() : data)), true);
            return;
        }
        const QJsonDocument doc = QJsonDocument::fromJson(data);
        m_escrowResult->setPlainText(QString::fromUtf8(doc.toJson(QJsonDocument::Indented)));
        setStatus(tr("Unsigned 2-of-3 escrow draft ready."));
    });
}
