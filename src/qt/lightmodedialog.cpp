// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/lightmodedialog.h>

#include <util/system.h>

#include <QCheckBox>
#include <QElapsedTimer>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollArea>
#include <QSettings>
#include <QTableWidget>
#include <QTimer>
#include <QVBoxLayout>

#include <functional>
#include <memory>

namespace {
constexpr int kProxyTimeoutMs = 12000;
constexpr int kMaxRawTxHexChars = 200000; // 100 KB raw tx cap (matches mastercoin-proxy)

void attachTimeout(QNetworkReply* reply, int timeoutMs)
{
    QTimer::singleShot(timeoutMs, reply, [reply]() {
        if (reply->isRunning()) reply->abort();
    });
}
} // namespace

bool LightModeDialog::isLightModeActive()
{
    return gArgs.GetBoolArg("-light", false);
}

bool LightModeDialog::applyLightModeArgs(ArgsManager& args, bool settingsEnabled)
{
    const bool enabled = args.IsArgSet("-light") ? args.GetBoolArg("-light", false) : settingsEnabled;
    if (!enabled) {
        return false;
    }
    args.ForceSetArg("-light", "1");
    args.SoftSetBoolArg("-networkactive", false);
    args.SoftSetBoolArg("-listen", false);
    args.SoftSetBoolArg("-listenonion", false);
    args.SoftSetBoolArg("-discover", false);
    args.SoftSetBoolArg("-dnsseed", false);
    args.SoftSetBoolArg("-fixedseeds", false);
    args.SoftSetBoolArg("-upnp", false);
    args.SoftSetBoolArg("-natpmp", false);
    return true;
}

bool LightModeDialog::isAllowedProxyUrl(const QUrl& url)
{
    if (!url.isValid() || url.isRelative()) return false;
    const QString scheme = url.scheme().toLower();
    const QString host = url.host().toLower();
    if (host.isEmpty()) return false;
    if (scheme == QStringLiteral("https")) {
        return true;
    }
    if (scheme == QStringLiteral("http")) {
        return host == QStringLiteral("127.0.0.1") ||
               host == QStringLiteral("localhost") ||
               host == QStringLiteral("::1");
    }
    return false;
}

bool LightModeDialog::isValidRawTxHex(const QString& hex)
{
    const QString trimmed = hex.trimmed();
    if (trimmed.isEmpty() || (trimmed.size() % 2) != 0 || trimmed.size() > kMaxRawTxHexChars) {
        return false;
    }
    for (const QChar c : trimmed) {
        const bool isHex = (c >= QLatin1Char('0') && c <= QLatin1Char('9')) ||
                           (c >= QLatin1Char('a') && c <= QLatin1Char('f')) ||
                           (c >= QLatin1Char('A') && c <= QLatin1Char('F'));
        if (!isHex) return false;
    }
    return true;
}

QByteArray LightModeDialog::buildRpcRequest(const QString& method, const QJsonArray& params, int id)
{
    QJsonObject req;
    req.insert(QStringLiteral("jsonrpc"), QStringLiteral("2.0"));
    req.insert(QStringLiteral("id"), id);
    req.insert(QStringLiteral("method"), method);
    req.insert(QStringLiteral("params"), params);
    return QJsonDocument(req).toJson(QJsonDocument::Compact);
}

bool LightModeDialog::parseRpcResponse(const QByteArray& body, QJsonObject& parsedOut, QString& errorOut)
{
    QJsonParseError jerr;
    const QJsonDocument doc = QJsonDocument::fromJson(body, &jerr);
    if (jerr.error != QJsonParseError::NoError || !doc.isObject()) {
        errorOut = QStringLiteral("Invalid JSON response from proxy: %1").arg(jerr.errorString());
        return false;
    }
    const QJsonObject obj = doc.object();
    const QJsonValue errVal = obj.value(QStringLiteral("error"));
    if (!errVal.isNull() && !errVal.isUndefined()) {
        if (errVal.isObject()) {
            const QJsonObject eo = errVal.toObject();
            errorOut = QStringLiteral("RPC error %1: %2")
                           .arg(eo.value(QStringLiteral("code")).toInt())
                           .arg(eo.value(QStringLiteral("message")).toString());
        } else {
            errorOut = QStringLiteral("RPC error: %1").arg(errVal.toVariant().toString());
        }
        return false;
    }
    parsedOut = obj;
    return true;
}

QString LightModeDialog::defaultProxyUrl()
{
    const std::string cliUrl = gArgs.GetArg("-lightproxy", "");
    if (!cliUrl.empty()) {
        return QString::fromStdString(cliUrl);
    }
    QSettings settings;
    const QString saved = settings.value(SETTINGS_KEY_PROXY_URL, QString::fromLatin1(DEFAULT_PROXY_URL)).toString().trimmed();
    return saved.isEmpty() ? QString::fromLatin1(DEFAULT_PROXY_URL) : saved;
}

LightModeDialog::LightModeDialog(QWidget* parent)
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

    const bool active = isLightModeActive();
    m_modeBanner = new QLabel(
        active
            ? tr("<b>LIGHT MODE ACTIVE (0 GB local blockchain)</b> — Full P2P block download is skipped. "
                 "Query live chain state, Omni/Mastercoin balances, and broadcast signed transactions via "
                 "<code>mastercoin-proxy</code>. Shielded (Alt+8) and Commerce (Alt+9) tabs work with 0 GB L1 sync.")
            : tr("<b>Full Node Mode</b> — Check the box below and restart Mastercoin-Qt (or launch with "
                 "<code>-light</code>) to run with <b>0 GB blockchain download</b> via <code>mastercoin-proxy</code>."),
        content);
    m_modeBanner->setWordWrap(true);
    m_modeBanner->setStyleSheet(
        active
            ? QStringLiteral("QLabel { background: #143624; color: #d8ffe6; border: 1px solid #2e8b57; border-radius: 6px; padding: 10px; }")
            : QStringLiteral("QLabel { background: #262b33; color: #e2e8f0; border: 1px solid #4a5568; border-radius: 6px; padding: 10px; }"));
    mainLayout->addWidget(m_modeBanner);

    // 1. Light Mode & Proxy Connection Settings
    auto* connGroup = new QGroupBox(tr("1. 0-Download Light Mode & Proxy Settings"), content);
    auto* connForm = new QFormLayout(connGroup);

    m_lightModeCheck = new QCheckBox(
        tr("Start Mastercoin-Qt in 0-Download Light Mode (skip full blockchain sync on next launch)"),
        connGroup);
    {
        QSettings settings;
        m_lightModeCheck->setChecked(settings.value(SETTINGS_KEY_ENABLED, active).toBool());
    }
    connForm->addRow(QString(), m_lightModeCheck);

    m_proxyUrlEdit = new QLineEdit(defaultProxyUrl(), connGroup);
    m_proxyUrlEdit->setPlaceholderText(tr("http://127.0.0.1:8338 (loopback/SSH tunnel) or https://proxy.example.com"));
    connForm->addRow(tr("mastercoin-proxy URL:"), m_proxyUrlEdit);

    m_apiKeyEdit = new QLineEdit(connGroup);
    m_apiKeyEdit->setEchoMode(QLineEdit::Password);
    m_apiKeyEdit->setPlaceholderText(tr("Optional X-API-Key (kept in memory, never logged)"));
    connForm->addRow(tr("Proxy X-API-Key:"), m_apiKeyEdit);

    auto* btnRow = new QHBoxLayout();
    m_checkProxyBtn = new QPushButton(tr("Check Proxy && Chain Tip"), connGroup);
    m_saveProxyBtn = new QPushButton(tr("Save Proxy URL"), connGroup);
    btnRow->addWidget(m_checkProxyBtn);
    btnRow->addWidget(m_saveProxyBtn);
    btnRow->addStretch();
    connForm->addRow(QString(), btnRow);

    m_proxyStatusLabel = new QLabel(
        tr("Status: not checked yet. Tip: tunnel a remote Signet/Mainnet proxy with "
           "<code>ssh -N -L 8338:127.0.0.1:8332 user@host</code>."),
        connGroup);
    m_proxyStatusLabel->setWordWrap(true);
    connForm->addRow(tr("Live Chain Tip:"), m_proxyStatusLabel);
    mainLayout->addWidget(connGroup);

    // 2. Omni / Mastercoin Address Balance Lookup
    auto* balGroup = new QGroupBox(tr("2. Instant Omni / Mastercoin Balance Lookup (0 GB Local Chain)"), content);
    auto* balLayout = new QVBoxLayout(balGroup);
    auto* addrRow = new QHBoxLayout();
    m_addressEdit = new QLineEdit(balGroup);
    m_addressEdit->setPlaceholderText(tr("Paste any Bitcoin / Mastercoin address (1..., 3..., bc1..., tb1...)"));
    m_lookupAddrBtn = new QPushButton(tr("Lookup Balances"), balGroup);
    addrRow->addWidget(m_addressEdit);
    addrRow->addWidget(m_lookupAddrBtn);
    balLayout->addLayout(addrRow);

    m_balanceTable = new QTableWidget(0, 4, balGroup);
    m_balanceTable->setHorizontalHeaderLabels({tr("Property ID"), tr("Balance"), tr("Reserved"), tr("Frozen")});
    m_balanceTable->horizontalHeader()->setStretchLastSection(true);
    m_balanceTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_balanceTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_balanceTable->setMinimumHeight(110);
    balLayout->addWidget(m_balanceTable);
    mainLayout->addWidget(balGroup);

    // 3. Transaction Inspector & Raw Tx Broadcaster
    auto* txGroup = new QGroupBox(tr("3. Transaction Lookup && Raw Signed Tx Broadcast"), content);
    auto* txLayout = new QVBoxLayout(txGroup);

    auto* txidRow = new QHBoxLayout();
    m_txidEdit = new QLineEdit(txGroup);
    m_txidEdit->setPlaceholderText(tr("64-hex txid to inspect via omni_gettransaction / getrawtransaction"));
    m_lookupTxBtn = new QPushButton(tr("Inspect Tx"), txGroup);
    txidRow->addWidget(m_txidEdit);
    txidRow->addWidget(m_lookupTxBtn);
    txLayout->addLayout(txidRow);

    m_rawTxEdit = new QPlainTextEdit(txGroup);
    m_rawTxEdit->setPlaceholderText(tr("Paste a locally-signed raw transaction hex to broadcast via mastercoin-proxy (sendrawtransaction)..."));
    m_rawTxEdit->setMaximumHeight(85);
    txLayout->addWidget(m_rawTxEdit);

    auto* bcastRow = new QHBoxLayout();
    m_broadcastBtn = new QPushButton(tr("Broadcast Signed Raw Tx via Proxy"), txGroup);
    bcastRow->addWidget(m_broadcastBtn);
    bcastRow->addStretch();
    txLayout->addLayout(bcastRow);

    m_outputLog = new QPlainTextEdit(txGroup);
    m_outputLog->setReadOnly(true);
    m_outputLog->setMinimumHeight(110);
    m_outputLog->setPlaceholderText(tr("Proxy responses and transaction details appear here..."));
    txLayout->addWidget(m_outputLog);
    mainLayout->addWidget(txGroup);

    mainLayout->addStretch();
    scroll->setWidget(content);
    outerLayout->addWidget(scroll);

    connect(m_lightModeCheck, &QCheckBox::stateChanged, this, &LightModeDialog::onLightToggleChanged);
    connect(m_checkProxyBtn, &QPushButton::clicked, this, &LightModeDialog::onCheckProxyClicked);
    connect(m_saveProxyBtn, &QPushButton::clicked, this, &LightModeDialog::onSaveProxyClicked);
    connect(m_lookupAddrBtn, &QPushButton::clicked, this, &LightModeDialog::onLookupAddressClicked);
    connect(m_lookupTxBtn, &QPushButton::clicked, this, &LightModeDialog::onLookupTxClicked);
    connect(m_broadcastBtn, &QPushButton::clicked, this, &LightModeDialog::onBroadcastRawTxClicked);
}

void LightModeDialog::onLightToggleChanged(int state)
{
    const bool enable = (state == Qt::Checked);
    QSettings settings;
    settings.setValue(SETTINGS_KEY_ENABLED, enable);
    m_outputLog->appendPlainText(
        enable
            ? tr("[Light Mode] Saved: Mastercoin-Qt will launch in 0-download Light Mode next time (restart to apply).")
            : tr("[Light Mode] Saved: Mastercoin-Qt will launch in normal Full Node Mode next time (restart to apply)."));
}

bool LightModeDialog::validateProxyConfig(QUrl& urlOut, QString& apiKeyOut)
{
    const QString rawUrl = m_proxyUrlEdit->text().trimmed();
    const QUrl url(rawUrl);
    if (!isAllowedProxyUrl(url)) {
        QMessageBox::warning(
            this,
            tr("Refused Unsafe Proxy URL"),
            tr("Light Proxy URL must use http:// on loopback (127.0.0.1, localhost, ::1) "
               "or https:// for remote TLS proxies.\n\nCleartext http:// to a remote host is refused "
               "to protect your API key and privacy."));
        return false;
    }
    urlOut = url;
    apiKeyOut = m_apiKeyEdit->text().trimmed();
    return true;
}

void LightModeDialog::onSaveProxyClicked()
{
    QUrl url;
    QString key;
    if (!validateProxyConfig(url, key)) return;
    QSettings settings;
    settings.setValue(SETTINGS_KEY_PROXY_URL, url.toString());
    m_outputLog->appendPlainText(tr("[Light Mode] Saved proxy URL: %1").arg(url.toString()));
}

void LightModeDialog::sendProxyRpc(const QString& method,
                                   const QJsonArray& params,
                                   std::function<void(const QJsonObject&, qint64 elapsedMs)> onOk,
                                   std::function<void(const QString&)> onErr)
{
    QUrl url;
    QString apiKey;
    if (!validateProxyConfig(url, apiKey)) {
        return;
    }

    QNetworkRequest req(url);
    req.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
    if (!apiKey.isEmpty()) {
        req.setRawHeader("X-API-Key", apiKey.toUtf8());
    }

    const QByteArray payload = buildRpcRequest(method, params, m_nextRpcId++);
    auto timer = std::make_shared<QElapsedTimer>();
    timer->start();

    QNetworkReply* reply = m_nam->post(req, payload);
    attachTimeout(reply, kProxyTimeoutMs);
    connect(reply, &QNetworkReply::finished, this, [reply, timer, onOk, onErr]() {
        const qint64 elapsed = timer->elapsed();
        const QByteArray body = reply->readAll();
        const QNetworkReply::NetworkError netErr = reply->error();
        const QString errStr = reply->errorString();
        reply->deleteLater();

        if (netErr != QNetworkReply::NoError && body.isEmpty()) {
            onErr(QStringLiteral("Network error: %1").arg(errStr));
            return;
        }
        QJsonObject parsed;
        QString parseErr;
        if (!parseRpcResponse(body, parsed, parseErr)) {
            onErr(parseErr);
            return;
        }
        onOk(parsed, elapsed);
    });
}

void LightModeDialog::onCheckProxyClicked()
{
    m_proxyStatusLabel->setText(tr("Checking proxy..."));
    sendProxyRpc(
        QStringLiteral("getblockchaininfo"),
        QJsonArray{},
        [this](const QJsonObject& obj, qint64 elapsedMs) {
            const QJsonObject res = obj.value(QStringLiteral("result")).toObject();
            const QString chain = res.value(QStringLiteral("chain")).toString(QStringLiteral("unknown"));
            const qint64 blocks = static_cast<qint64>(res.value(QStringLiteral("blocks")).toDouble());
            const qint64 headers = static_cast<qint64>(res.value(QStringLiteral("headers")).toDouble());
            const QString best = res.value(QStringLiteral("bestblockhash")).toString();
            const QString shortHash = best.size() > 16 ? best.left(16) + QStringLiteral("...") : best;
            m_proxyStatusLabel->setText(
                tr("Connected (%1 ms) — Chain: <b>%2</b> | Blocks: <b>%3</b> / %4 | Tip: <code>%5</code>")
                    .arg(elapsedMs)
                    .arg(chain.toHtmlEscaped())
                    .arg(blocks)
                    .arg(headers)
                    .arg(shortHash.toHtmlEscaped()));
            m_outputLog->appendPlainText(
                tr("[Proxy OK %1 ms] chain=%2 blocks=%3 headers=%4 tip=%5")
                    .arg(elapsedMs).arg(chain).arg(blocks).arg(headers).arg(shortHash));
        },
        [this](const QString& err) {
            m_proxyStatusLabel->setText(tr("<span style='color:#ff6b6b;'>Proxy unreachable: %1</span>").arg(err.toHtmlEscaped()));
            m_outputLog->appendPlainText(tr("[Proxy Error] %1").arg(err));
        });
}

void LightModeDialog::onLookupAddressClicked()
{
    const QString addr = m_addressEdit->text().trimmed();
    if (addr.isEmpty()) {
        QMessageBox::information(this, tr("Address Required"), tr("Enter a Bitcoin / Mastercoin address first."));
        return;
    }
    QJsonArray params;
    params.append(addr);

    sendProxyRpc(
        QStringLiteral("omni_getallbalancesforaddress"),
        params,
        [this, addr](const QJsonObject& obj, qint64 elapsedMs) {
            const QJsonArray arr = obj.value(QStringLiteral("result")).toArray();
            m_balanceTable->setRowCount(0);
            for (const QJsonValue& v : arr) {
                const QJsonObject item = v.toObject();
                const int row = m_balanceTable->rowCount();
                m_balanceTable->insertRow(row);
                m_balanceTable->setItem(row, 0, new QTableWidgetItem(QString::number(item.value(QStringLiteral("propertyid")).toInt())));
                m_balanceTable->setItem(row, 1, new QTableWidgetItem(item.value(QStringLiteral("balance")).toString()));
                m_balanceTable->setItem(row, 2, new QTableWidgetItem(item.value(QStringLiteral("reserved")).toString()));
                m_balanceTable->setItem(row, 3, new QTableWidgetItem(item.value(QStringLiteral("frozen")).toString()));
            }
            m_outputLog->appendPlainText(
                tr("[Balances %1 ms] %2 -> %3 Omni/Mastercoin asset(s)").arg(elapsedMs).arg(addr).arg(arr.size()));
        },
        [this](const QString& err) {
            m_outputLog->appendPlainText(tr("[Balance Lookup Error] %1").arg(err));
        });
}

void LightModeDialog::onLookupTxClicked()
{
    const QString txid = m_txidEdit->text().trimmed();
    if (txid.size() != 64 || !isValidRawTxHex(txid)) {
        QMessageBox::warning(this, tr("Invalid Txid"), tr("Enter a valid 64-character hex transaction ID."));
        return;
    }
    QJsonArray params;
    params.append(txid);

    sendProxyRpc(
        QStringLiteral("omni_gettransaction"),
        params,
        [this, txid](const QJsonObject& obj, qint64 elapsedMs) {
            const QString pretty = QString::fromUtf8(
                QJsonDocument(obj.value(QStringLiteral("result")).toObject()).toJson(QJsonDocument::Indented));
            m_outputLog->appendPlainText(tr("[omni_gettransaction %1 ms] %2:\n%3").arg(elapsedMs).arg(txid, pretty));
        },
        [this, txid](const QString& omniErr) {
            // Fall back to Bitcoin getrawtransaction(txid, true) for non-Omni L1 transactions
            QJsonArray btcParams;
            btcParams.append(txid);
            btcParams.append(true);
            sendProxyRpc(
                QStringLiteral("getrawtransaction"),
                btcParams,
                [this, txid](const QJsonObject& obj, qint64 elapsedMs) {
                    const QString pretty = QString::fromUtf8(
                        QJsonDocument(obj.value(QStringLiteral("result")).toObject()).toJson(QJsonDocument::Indented));
                    m_outputLog->appendPlainText(tr("[getrawtransaction %1 ms] %2:\n%3").arg(elapsedMs).arg(txid, pretty));
                },
                [this, omniErr](const QString& btcErr) {
                    m_outputLog->appendPlainText(tr("[Tx Lookup Error] omni: %1 | btc: %2").arg(omniErr, btcErr));
                });
        });
}

void LightModeDialog::onBroadcastRawTxClicked()
{
    const QString rawHex = m_rawTxEdit->toPlainText().trimmed();
    if (!isValidRawTxHex(rawHex)) {
        QMessageBox::warning(
            this,
            tr("Invalid Raw Transaction Hex"),
            tr("Paste valid even-length hexadecimal transaction bytes (<= 100 KB) before broadcasting."));
        return;
    }

    const auto reply = QMessageBox::question(
        this,
        tr("Confirm Broadcast via Light Proxy"),
        tr("Broadcast this signed transaction (%1 bytes) via %2?")
            .arg(rawHex.size() / 2)
            .arg(m_proxyUrlEdit->text().trimmed()),
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);
    if (reply != QMessageBox::Yes) {
        return;
    }

    QJsonArray params;
    params.append(rawHex);
    sendProxyRpc(
        QStringLiteral("sendrawtransaction"),
        params,
        [this](const QJsonObject& obj, qint64 elapsedMs) {
            const QString txid = obj.value(QStringLiteral("result")).toString();
            m_outputLog->appendPlainText(tr("[Broadcast OK %1 ms] txid: %2").arg(elapsedMs).arg(txid));
        },
        [this](const QString& err) {
            m_outputLog->appendPlainText(tr("[Broadcast Error] %1").arg(err));
        });
}
