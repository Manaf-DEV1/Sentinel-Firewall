#include "SentinelGui.h"

#include <QTimer>
#include <QSslError>
#include <QApplication>
#include <QShortcut>
#include <QMessageBox>
#include <QProcess>
#include <QComboBox>
#include <QCheckBox>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QGridLayout>
#include <QGroupBox>
#include <QLabel>
#include <QTextEdit>
#include <QPlainTextEdit>
#include <QTableWidget>
#include <QHeaderView>
#include <QLineEdit>
#include <QPushButton>
#include <QTabWidget>
#include <QFileDialog>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QDateTime>
#include <QStatusBar>
#include <QFrame>
#include <QScrollBar>
#include <QFileInfo>
#include <QBrush>
#include <QColor>

// ───────────────────────── construction ─────────────────────────
SentinelGui::SentinelGui(QWidget* parent) : QMainWindow(parent)
{
    setWindowTitle("SentinelFirewall — Control Panel");
    resize(1100, 760);

    m_nam = new QNetworkAccessManager(this);

    // Read the API key from the standard location if present.
    // Prefer the API key from the environment (run-gui.sh reads the root-only
    // key file with sudo and exports it here), falling back to reading the file
    // directly in case the GUI was launched as root.
    m_apiKey = qEnvironmentVariable("SENTINEL_API_KEY");
    // Allow the base URL to be overridden via env (e.g. the plaintext fallback
    // sets http://127.0.0.1:8443). Defaults to the https loopback otherwise.
    {
        const QString envBase = qEnvironmentVariable("SENTINEL_API_BASE");
        if (!envBase.isEmpty()) m_base = envBase;
    }
    if (m_apiKey.isEmpty()) {
        QFile kf("/etc/sentinel/initial-api-key.txt");
        if (kf.open(QFile::ReadOnly)) {
            const QList<QByteArray> lines = kf.readAll().split('\n');
            for (const QByteArray& l : lines) {
                QByteArray t = l.trimmed();
                if (!t.isEmpty() && !t.startsWith('#')) { m_apiKey = QString::fromUtf8(t); break; }
            }
            kf.close();
        }
    }

    // ── top bar: connection target + key + status dot ──
    auto* top = new QWidget;
    auto* topLay = new QHBoxLayout(top);
    topLay->setContentsMargins(10, 8, 10, 8);

    m_connDot = new QLabel("●");
    m_connDot->setStyleSheet("color:#888; font-size:18px;");
    m_connText = new QLabel("connecting…");
    m_connText->setStyleSheet("font-weight:bold;");

    m_baseEdit = new QLineEdit(m_base);
    m_baseEdit->setMaximumWidth(220);
    m_keyEdit = new QLineEdit(m_apiKey);
    m_keyEdit->setEchoMode(QLineEdit::Password);
    m_keyEdit->setPlaceholderText("API key");
    m_keyEdit->setMaximumWidth(180);
    auto* applyBtn = new QPushButton("Apply");
    connect(applyBtn, &QPushButton::clicked, this, [this]() {
        m_base = m_baseEdit->text().trimmed();
        m_apiKey = m_keyEdit->text().trimmed();
        refreshAll();
    });

    topLay->addWidget(m_connDot);
    topLay->addWidget(m_connText);
    topLay->addStretch();
    topLay->addWidget(new QLabel("API:"));
    topLay->addWidget(m_baseEdit);
    topLay->addWidget(new QLabel("Key:"));
    topLay->addWidget(m_keyEdit);
    topLay->addWidget(applyBtn);

    // ── Exit: the appliance GUI runs fullscreen with no window manager, so give
    //    the operator an unmistakable way out. Button + Esc + Ctrl-Q all quit;
    //    F11 toggles fullscreen for setups that DO have a window manager. ──
    auto* exitBtn = new QPushButton("✕ Exit");
    exitBtn->setToolTip("Close the control panel (Esc or Ctrl-Q). The firewall keeps running.");
    exitBtn->setStyleSheet("QPushButton{color:#fff;background:#c0392b;font-weight:bold;"
                           "padding:4px 12px;border-radius:3px;} QPushButton:hover{background:#e74c3c;}");
    topLay->addWidget(exitBtn);

    // ── tabs ──
    auto* tabs = new QTabWidget;
    tabs->addTab(buildOverviewTab(),   "Overview");
    tabs->addTab(buildDetectionTab(),  "Detection");
    tabs->addTab(buildSubmitTab(),     "Submit File");
    tabs->addTab(buildEnginesTab(),    "Engines");
    tabs->addTab(buildDownloadsTab(),  "Downloads");
    tabs->addTab(buildGeoTab(),        "Geo");
    tabs->addTab(buildDnsTab(),        "DNS");
    tabs->addTab(buildHoneypotTab(),   "Honeypot");
    tabs->addTab(buildReconTab(),      "Recon");
    tabs->addTab(buildDevicesTab(),    "Devices");
    tabs->addTab(buildGatewayTab(),    "Gateway");
    tabs->addTab(buildSiemTab(),       "SIEM");
    tabs->addTab(buildFleetTab(),      "Fleet");
    tabs->addTab(buildRulesTab(),      "Rules");
    tabs->addTab(buildVulnTab(),       "Vulnerabilities");
    tabs->addTab(buildAiTab(),         "AI");
    tabs->addTab(buildLogTab(),        "Live Log");

    auto* central = new QWidget;
    auto* lay = new QVBoxLayout(central);
    lay->setContentsMargins(0, 0, 0, 0);
    lay->addWidget(top);
    lay->addWidget(tabs);
    setCentralWidget(central);

    statusBar()->showMessage("SentinelFirewall control panel — polling every 5s");

    // ── close handling (paired with the Exit button above) ──
    auto confirmQuit = [this]() {
        const auto r = QMessageBox::question(this, "Exit SentinelFirewall console",
            "Close the control panel and return to the terminal?\n\n"
            "The firewall and all engines keep running in the background.",
            QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
        if (r == QMessageBox::Yes) qApp->quit();
    };
    connect(exitBtn, &QPushButton::clicked, this, confirmQuit);
    // Esc → confirm-quit (the first key most operators reach for on a kiosk screen).
    connect(new QShortcut(QKeySequence(Qt::Key_Escape), this), &QShortcut::activated, this, confirmQuit);
    // Ctrl-Q → quit immediately.
    connect(new QShortcut(QKeySequence(Qt::CTRL | Qt::Key_Q), this), &QShortcut::activated,
            this, []{ qApp->quit(); });
    // F11 → toggle fullscreen (useful where a window manager is present).
    connect(new QShortcut(QKeySequence(Qt::Key_F11), this), &QShortcut::activated, this,
            [this]{ if (isFullScreen()) showNormal(); else showFullScreen(); });

    // ── auto-refresh ──
    m_refreshTimer = new QTimer(this);
    connect(m_refreshTimer, &QTimer::timeout, this, &SentinelGui::refreshAll);
    m_refreshTimer->start(5000);
    QTimer::singleShot(200, this, &SentinelGui::refreshAll);
}

// ───────────────────────── networking helpers ─────────────────────────
QNetworkRequest SentinelGui::makeRequest(const QString& path) const
{
    QNetworkRequest req{QUrl(m_base + path)};
    req.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");
    if (!m_apiKey.isEmpty())
        req.setRawHeader("Authorization", ("Bearer " + m_apiKey).toUtf8());
    // Accept the firewall's self-signed cert (loopback only).
    if (m_base.startsWith("https")) {
        QSslConfiguration ssl = QSslConfiguration::defaultConfiguration();
        ssl.setPeerVerifyMode(QSslSocket::VerifyNone);
        req.setSslConfiguration(ssl);
    }
    return req;
}

void SentinelGui::get(const QString& path, std::function<void(QNetworkReply*)> cb)
{
    QNetworkReply* r = m_nam->get(makeRequest(path));
    if (m_base.startsWith("https")) {
        r->ignoreSslErrors();
        // Explicitly swallow SSL errors (self-signed loopback cert) so a handshake
        // complaint can't leave the reply hanging without firing finished().
        connect(r, &QNetworkReply::sslErrors, r,
                [r](const QList<QSslError>&){ r->ignoreSslErrors(); });
    }
    // Safety timeout: if the reply hasn't finished in 4s, abort it so finished()
    // fires (with an error) and the UI updates to 'offline' instead of being
    // stuck forever on the initial 'connecting…' placeholder.
    QTimer* t = new QTimer(r);
    t->setSingleShot(true);
    connect(t, &QTimer::timeout, r, [r]() {
        if (r->isRunning()) r->abort();
    });
    t->start(4000);
    connect(r, &QNetworkReply::finished, this, [r, cb]() { cb(r); r->deleteLater(); });
}

void SentinelGui::post(const QString& path, const QByteArray& body,
                       std::function<void(QNetworkReply*)> cb)
{
    QNetworkReply* r = m_nam->post(makeRequest(path), body);
    if (m_base.startsWith("https")) r->ignoreSslErrors();
    connect(r, &QNetworkReply::finished, this, [r, cb]() { cb(r); r->deleteLater(); });
}

void SentinelGui::setConnected(bool ok, const QString& detail)
{
    m_connDot->setStyleSheet(ok ? "color:#2ecc71; font-size:18px;"
                                : "color:#e74c3c; font-size:18px;");
    m_connText->setText(ok ? "connected" : ("offline" + (detail.isEmpty() ? "" : " — " + detail)));
}

// ───────────────────────── refresh ─────────────────────────
void SentinelGui::refreshAll()
{
    get("/api/v1/health",          [this](QNetworkReply* r){ onHealthReply(r); });
    get("/api/v1/status",          [this](QNetworkReply* r){ onStatusReply(r); });
    get("/api/v1/inline/stats",    [this](QNetworkReply* r){ onInlineStatsReply(r); });
    get("/api/v1/rules",           [this](QNetworkReply* r){ onRulesReply(r); });
    get("/api/v1/vulnerabilities", [this](QNetworkReply* r){ onVulnReply(r); });
    get("/api/v1/ai/status",       [this](QNetworkReply* r){ onAiStatusReply(r); });
    get("/api/v1/ai/key",          [this](QNetworkReply* r){ onAiKeyReply(r); });
    get("/api/v1/engines",         [this](QNetworkReply* r){ onEnginesReply(r); });
    get("/api/v1/downloads",       [this](QNetworkReply* r){ onDownloadsReply(r); });
    get("/api/v1/geo",             [this](QNetworkReply* r){ onGeoReply(r); });
    get("/api/v1/dns",             [this](QNetworkReply* r){ onDnsReply(r); });
    get("/api/v1/honeypot",        [this](QNetworkReply* r){ onHoneypotReply(r); });
    get("/api/v1/recon",           [this](QNetworkReply* r){ onReconReply(r); });
    get("/api/v1/devices",         [this](QNetworkReply* r){ onDevicesReply(r); });
    reloadLogTail();
}

// ───────────────────────── reply handlers ─────────────────────────
static QJsonDocument readJson(QNetworkReply* r, bool* ok) {
    QByteArray b = r->readAll();
    QJsonParseError e{};
    QJsonDocument d = QJsonDocument::fromJson(b, &e);
    if (ok) *ok = (e.error == QJsonParseError::NoError && r->error() == QNetworkReply::NoError);
    return d;
}

void SentinelGui::onHealthReply(QNetworkReply* r)
{
    bool ok = (r->error() == QNetworkReply::NoError);
    QString detail;
    if (!ok) {
        if (r->error() == QNetworkReply::ConnectionRefusedError ||
            r->error() == QNetworkReply::HostNotFoundError ||
            r->error() == QNetworkReply::TimeoutError) {
            detail = "firewall not running? start it: sudo systemctl start sentinel";
        } else if (r->error() == QNetworkReply::AuthenticationRequiredError ||
                   r->error() == QNetworkReply::ContentAccessDenied) {
            detail = m_apiKey.isEmpty()
                ? "no API key — launch via ./run-gui.sh, or paste the key above"
                : "API key rejected — check the key field";
        } else {
            detail = r->errorString();
        }
    }
    setConnected(ok, detail);
}

void SentinelGui::onStatusReply(QNetworkReply* r)
{
    bool ok = false; QJsonDocument d = readJson(r, &ok);
    if (!ok) return;
    QJsonObject s = d.object();

    auto secs = s.value("uptime_seconds").toInt();
    int h = secs / 3600, m = (secs % 3600) / 60, sec = secs % 60;
    m_kpiUptime->setText(QString("%1h %2m %3s").arg(h).arg(m).arg(sec));
    m_kpiBlocked->setText(QString::number(s.value("threats_blocked").toInt()));
    m_kpiPackets->setText(QString::number(s.value("packets_processed").toInt()));
    m_kpiRules->setText(QString::number(s.value("rules_evaluated").toInt()));
    m_kpiAlerts->setText(QString::number(s.value("recent_alerts").toInt()));
    m_kpiIface->setText(s.value("interface").toString("—"));

    m_statusJson->setText(QString::fromUtf8(QJsonDocument(s).toJson(QJsonDocument::Indented)));
}

void SentinelGui::onInlineStatsReply(QNetworkReply* r)
{
    bool ok = false; QJsonDocument d = readJson(r, &ok);
    if (!ok) return;
    QJsonObject s = d.object();
    int blocked = s.value("blocked").toInt(s.value("total_blocked").toInt());
    int allowed = s.value("allowed").toInt(s.value("total_allowed").toInt());
    m_detBlocked->setText(QString::number(blocked));
    m_detAllowed->setText(QString::number(allowed));
    m_detTotal->setText(QString::number(blocked + allowed));
    m_inlineJson->setText(QString::fromUtf8(QJsonDocument(s).toJson(QJsonDocument::Indented)));
}

void SentinelGui::onRulesReply(QNetworkReply* r)
{
    bool ok = false; QJsonDocument d = readJson(r, &ok);
    if (!ok) return;
    QJsonArray arr = d.isArray() ? d.array() : d.object().value("rules").toArray();
    m_rulesTable->setRowCount(0);
    for (const QJsonValue& v : arr) {
        QJsonObject o = v.toObject();
        int row = m_rulesTable->rowCount();
        m_rulesTable->insertRow(row);
        auto put = [&](int col, const QString& key) {
            m_rulesTable->setItem(row, col, new QTableWidgetItem(o.value(key).toVariant().toString()));
        };
        put(0, "action"); put(1, "protocol"); put(2, "source");
        put(3, "destination"); put(4, "port");
    }
}

void SentinelGui::onVulnReply(QNetworkReply* r)
{
    bool ok = false; QJsonDocument d = readJson(r, &ok);
    if (!ok) return;
    QJsonArray arr = d.isArray() ? d.array() : d.object().value("vulnerabilities").toArray();
    m_vulnTable->setRowCount(0);
    int shown = 0;
    for (const QJsonValue& v : arr) {
        if (shown++ >= 200) break;   // cap display
        QJsonObject o = v.toObject();
        int row = m_vulnTable->rowCount();
        m_vulnTable->insertRow(row);
        m_vulnTable->setItem(row, 0, new QTableWidgetItem(o.value("cve").toVariant().toString()));
        m_vulnTable->setItem(row, 1, new QTableWidgetItem(o.value("cvss").toVariant().toString()));
        m_vulnTable->setItem(row, 2, new QTableWidgetItem(o.value("kev").toVariant().toString()));
        m_vulnTable->setItem(row, 3, new QTableWidgetItem(o.value("description").toVariant().toString()));
    }
}

void SentinelGui::onAiStatusReply(QNetworkReply* r)
{
    bool ok = false; QJsonDocument d = readJson(r, &ok);
    if (!ok) { m_aiStatus->setText("AI status unavailable."); return; }
    m_aiStatus->setText(QString::fromUtf8(QJsonDocument(d.object()).toJson(QJsonDocument::Indented)));
}

// ───────────────────────── tab builders ─────────────────────────
static QGroupBox* kpiBox(const QString& title, QLabel** out) {
    auto* box = new QGroupBox(title);
    auto* lay = new QVBoxLayout(box);
    *out = new QLabel("—");
    (*out)->setAlignment(Qt::AlignCenter);
    (*out)->setStyleSheet("font-size:26px; font-weight:bold; color:#2c7be5;");
    lay->addWidget(*out);
    return box;
}

QWidget* SentinelGui::buildOverviewTab()
{
    auto* w = new QWidget;
    auto* lay = new QVBoxLayout(w);

    auto* kpis = new QWidget;
    auto* grid = new QGridLayout(kpis);
    grid->addWidget(kpiBox("Uptime",          &m_kpiUptime),  0, 0);
    grid->addWidget(kpiBox("Threats Blocked", &m_kpiBlocked), 0, 1);
    grid->addWidget(kpiBox("Packets",         &m_kpiPackets), 0, 2);
    grid->addWidget(kpiBox("Rules Evaluated", &m_kpiRules),   1, 0);
    grid->addWidget(kpiBox("Recent Alerts",   &m_kpiAlerts),  1, 1);
    grid->addWidget(kpiBox("Interface",       &m_kpiIface),   1, 2);
    lay->addWidget(kpis);

    auto* raw = new QGroupBox("Full engine statistics (GET /api/v1/status)");
    auto* rawLay = new QVBoxLayout(raw);
    m_statusJson = new QTextEdit;
    m_statusJson->setReadOnly(true);
    m_statusJson->setStyleSheet("font-family:monospace; font-size:11px;");
    rawLay->addWidget(m_statusJson);
    lay->addWidget(raw, 1);
    return w;
}

QWidget* SentinelGui::buildDetectionTab()
{
    auto* w = new QWidget;
    auto* lay = new QVBoxLayout(w);

    auto* kpis = new QWidget;
    auto* grid = new QGridLayout(kpis);
    grid->addWidget(kpiBox("Blocked", &m_detBlocked), 0, 0);
    grid->addWidget(kpiBox("Allowed", &m_detAllowed), 0, 1);
    grid->addWidget(kpiBox("Total",   &m_detTotal),   0, 2);
    lay->addWidget(kpis);

    auto* raw = new QGroupBox("Inline analysis stats (GET /api/v1/inline/stats)");
    auto* rawLay = new QVBoxLayout(raw);
    m_inlineJson = new QTextEdit;
    m_inlineJson->setReadOnly(true);
    m_inlineJson->setStyleSheet("font-family:monospace; font-size:11px;");
    rawLay->addWidget(m_inlineJson);
    lay->addWidget(raw, 1);
    return w;
}

QWidget* SentinelGui::buildSubmitTab()
{
    auto* w = new QWidget;
    auto* lay = new QVBoxLayout(w);

    auto* row = new QWidget;
    auto* rowLay = new QHBoxLayout(row);
    m_submitPath = new QLineEdit;
    m_submitPath->setPlaceholderText("Path to a file to analyze…");
    auto* browse = new QPushButton("Browse…");
    connect(browse, &QPushButton::clicked, this, [this]() {
        QString f = QFileDialog::getOpenFileName(this, "Choose a file to submit");
        if (!f.isEmpty()) m_submitPath->setText(f);
    });
    auto* submit = new QPushButton("Submit for analysis");
    connect(submit, &QPushButton::clicked, this, &SentinelGui::submitFile);
    rowLay->addWidget(m_submitPath, 1);
    rowLay->addWidget(browse);
    rowLay->addWidget(submit);
    lay->addWidget(row);

    auto* note = new QLabel("Submits the file's bytes (base64) to "
                            "POST /api/v1/inline/submit and shows the verdict. "
                            "Large files may take time — the full engine pipeline runs.");
    note->setWordWrap(true);
    note->setStyleSheet("color:#777;");
    lay->addWidget(note);

    auto* res = new QGroupBox("Verdict");
    auto* resLay = new QVBoxLayout(res);
    m_submitResult = new QTextEdit;
    m_submitResult->setReadOnly(true);
    m_submitResult->setStyleSheet("font-family:monospace; font-size:12px;");
    resLay->addWidget(m_submitResult);
    lay->addWidget(res, 1);
    return w;
}

QWidget* SentinelGui::buildRulesTab()
{
    auto* w = new QWidget;
    auto* lay = new QVBoxLayout(w);

    m_rulesTable = new QTableWidget(0, 5);
    m_rulesTable->setHorizontalHeaderLabels({"Action","Protocol","Source","Destination","Port"});
    m_rulesTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
    m_rulesTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    lay->addWidget(m_rulesTable, 1);

    auto* add = new QGroupBox("Add a rule (POST /api/v1/rules)");
    auto* addLay = new QHBoxLayout(add);
    m_ruleAction = new QLineEdit; m_ruleAction->setPlaceholderText("action (allow/block)");
    m_ruleProto  = new QLineEdit; m_ruleProto->setPlaceholderText("protocol (tcp/udp/any)");
    m_ruleSrc    = new QLineEdit; m_ruleSrc->setPlaceholderText("source");
    m_ruleDst    = new QLineEdit; m_ruleDst->setPlaceholderText("destination");
    m_rulePort   = new QLineEdit; m_rulePort->setPlaceholderText("port");
    auto* addBtn = new QPushButton("Add");
    connect(addBtn, &QPushButton::clicked, this, &SentinelGui::addRule);
    addLay->addWidget(m_ruleAction); addLay->addWidget(m_ruleProto);
    addLay->addWidget(m_ruleSrc); addLay->addWidget(m_ruleDst);
    addLay->addWidget(m_rulePort); addLay->addWidget(addBtn);
    lay->addWidget(add);

    // Quick allowlist: one-click rules for trusted destinations. These are
    // DESTINATION (network) allowlists — they allow traffic TO a given host/
    // range. NOTE: this is not a code-signature check ("signed by Microsoft");
    // the firewall does not currently read PE Authenticode signatures, so an
    // honest allowlist matches network destinations, not who signed a binary.
    auto* quick = new QGroupBox("Quick allowlist (trusted network destinations)");
    auto* qLay = new QVBoxLayout(quick);
    auto* qNote = new QLabel(
        "Allow traffic to a trusted destination. This matches network "
        "address/range — it is NOT a binary code-signature check.");
    qNote->setWordWrap(true);
    qNote->setStyleSheet("color:#777;");
    qLay->addWidget(qNote);

    auto* qRow = new QWidget;
    auto* qRowLay = new QHBoxLayout(qRow);
    auto* msBtn = new QPushButton("Allow Microsoft ranges");
    connect(msBtn, &QPushButton::clicked, this, [this]() {
        // Microsoft / Azure published ranges (representative /8-/16 prefixes).
        for (const QString& cidr : {QStringLiteral("13.107.0.0/16"),
                                    QStringLiteral("20.0.0.0/8"),
                                    QStringLiteral("40.0.0.0/8"),
                                    QStringLiteral("52.0.0.0/8"),
                                    QStringLiteral("204.79.197.0/24")}) {
            QJsonObject body{{"action","ALLOW"},{"protocol","any"},{"source","any"},
                             {"destination",cidr},{"port","any"},
                             {"comment","Quick allowlist: Microsoft/Azure"}};
            post("/api/v1/rules", QJsonDocument(body).toJson(), [](QNetworkReply* r){ r->error(); });
        }
        statusBar()->showMessage("Added Microsoft/Azure allow rules", 4000);
        get("/api/v1/rules", [this](QNetworkReply* rr){ onRulesReply(rr); });
    });
    auto* trustedEdit = new QLineEdit;
    trustedEdit->setPlaceholderText("trusted host or CIDR, e.g. 203.0.113.10 or 10.0.0.0/8");
    auto* trustedBtn = new QPushButton("Allow this destination");
    connect(trustedBtn, &QPushButton::clicked, this, [this, trustedEdit]() {
        const QString dst = trustedEdit->text().trimmed();
        if (dst.isEmpty()) return;
        QJsonObject body{{"action","ALLOW"},{"protocol","any"},{"source","any"},
                         {"destination",dst},{"port","any"},
                         {"comment","Quick allowlist: user-trusted destination"}};
        post("/api/v1/rules", QJsonDocument(body).toJson(), [this](QNetworkReply* r){
            if (r->error()==QNetworkReply::NoError)
                get("/api/v1/rules", [this](QNetworkReply* rr){ onRulesReply(rr); });
        });
    });
    qRowLay->addWidget(msBtn);
    qRowLay->addWidget(trustedEdit, 1);
    qRowLay->addWidget(trustedBtn);
    qLay->addWidget(qRow);
    lay->addWidget(quick);
    return w;
}

QWidget* SentinelGui::buildVulnTab()
{
    auto* w = new QWidget;
    auto* lay = new QVBoxLayout(w);
    auto* note = new QLabel("Live vulnerability feed (GET /api/v1/vulnerabilities) — "
                            "NVD / CISA KEV / GitHub Advisories.");
    note->setStyleSheet("color:#777;");
    lay->addWidget(note);

    // ── Fix-all & harden: trigger the CommanderAutoFix remediation agent ──
    auto* actionRow = new QHBoxLayout;
    auto* fixBtn = new QPushButton("🛡  Fix all & Harden");
    fixBtn->setToolTip("Apply CIS-aligned kernel/network hardening, review every active CVE's "
                       "mitigation, and (if a Claude key is set) apply an AI-tailored, "
                       "safety-vetted hardening plan for the active CVEs.");
    connect(fixBtn, &QPushButton::clicked, this, &SentinelGui::fixAllVulns);
    m_vulnFixStatus = new QLabel("");
    m_vulnFixStatus->setWordWrap(true);
    m_vulnFixStatus->setStyleSheet("color:#777;");
    actionRow->addWidget(fixBtn);
    actionRow->addWidget(m_vulnFixStatus, 1);
    lay->addLayout(actionRow);

    m_vulnTable = new QTableWidget(0, 4);
    m_vulnTable->setHorizontalHeaderLabels({"CVE","CVSS","KEV","Description"});
    m_vulnTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_vulnTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    m_vulnTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    m_vulnTable->horizontalHeader()->setSectionResizeMode(3, QHeaderView::Stretch);
    m_vulnTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    lay->addWidget(m_vulnTable, 1);
    return w;
}

QWidget* SentinelGui::buildAiTab()
{
    auto* w = new QWidget;
    auto* lay = new QVBoxLayout(w);

    auto* st = new QGroupBox("AI orchestrator status (GET /api/v1/ai/status)");
    auto* stLay = new QVBoxLayout(st);
    m_aiStatus = new QTextEdit;
    m_aiStatus->setReadOnly(true);
    m_aiStatus->setStyleSheet("font-family:monospace; font-size:11px;");
    stLay->addWidget(m_aiStatus);
    lay->addWidget(st, 1);

    // ── Claude API key — the one-stop way to enable the AI arbiter from the GUI ──
    auto* keyBox = new QGroupBox("Claude API key — enables the AI arbiter");
    auto* keyLay = new QVBoxLayout(keyBox);
    m_aiKeyStatus = new QLabel("checking…");
    m_aiKeyStatus->setWordWrap(true);
    keyLay->addWidget(m_aiKeyStatus);
    auto* keyRow = new QHBoxLayout;
    m_anthropicKeyEdit = new QLineEdit;
    m_anthropicKeyEdit->setEchoMode(QLineEdit::Password);   // never shows the key on screen
    m_anthropicKeyEdit->setPlaceholderText("sk-ant-…  (paste your Anthropic key)");
    auto* saveKey  = new QPushButton("Save key");
    auto* clearKey = new QPushButton("Clear");
    connect(saveKey, &QPushButton::clicked, this, &SentinelGui::saveAnthropicKey);
    connect(clearKey, &QPushButton::clicked, this, [this]() {
        m_anthropicKeyEdit->clear();
        post("/api/v1/ai/key",
             QJsonDocument(QJsonObject{{"api_key",""},{"persist",true}}).toJson(),
             [this](QNetworkReply* r){ onAiKeyReply(r); });   // empty = disable arbiter
    });
    keyRow->addWidget(m_anthropicKeyEdit, 1);
    keyRow->addWidget(saveKey);
    keyRow->addWidget(clearKey);
    keyLay->addLayout(keyRow);
    auto* hint = new QLabel("Stored root-only on the firewall host; applies immediately and "
                            "survives restarts — no terminal needed. Without a key the AI layer "
                            "stays dormant (signature/heuristic/sandbox detection still runs).");
    hint->setWordWrap(true);
    hint->setStyleSheet("color:#777; font-size:11px;");
    keyLay->addWidget(hint);
    lay->addWidget(keyBox);

    auto* cmd = new QGroupBox("Send AI command (POST /api/v1/ai/command)");
    auto* cmdLay = new QHBoxLayout(cmd);
    m_aiCmd = new QLineEdit;
    m_aiCmd->setPlaceholderText("command / prompt…");
    auto* send = new QPushButton("Send");
    connect(send, &QPushButton::clicked, this, &SentinelGui::sendAiCommand);
    cmdLay->addWidget(m_aiCmd, 1);
    cmdLay->addWidget(send);
    lay->addWidget(cmd);

    m_aiResponse = new QTextEdit;
    m_aiResponse->setReadOnly(true);
    m_aiResponse->setStyleSheet("font-family:monospace; font-size:11px;");
    m_aiResponse->setMaximumHeight(160);
    lay->addWidget(m_aiResponse);
    return w;
}

QWidget* SentinelGui::buildEnginesTab()
{
    auto* w = new QWidget;
    auto* lay = new QVBoxLayout(w);
    auto* note = new QLabel(
        "Enable or disable detection engines live (GET/POST /api/v1/engines). "
        "Only engines that genuinely support start/stop are listed — this is real "
        "control, not cosmetic toggles. Some engines (IDS, device scanner) run "
        "continuously and are not individually toggleable.");
    note->setWordWrap(true);
    note->setStyleSheet("color:#777;");
    lay->addWidget(note);

    m_enginesTable = new QTableWidget(0, 3);
    m_enginesTable->setHorizontalHeaderLabels({"Engine","Description","Control"});
    m_enginesTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_enginesTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    m_enginesTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    m_enginesTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    lay->addWidget(m_enginesTable, 1);
    return w;
}

void SentinelGui::onEnginesReply(QNetworkReply* r)
{
    bool ok = false; QJsonDocument d = readJson(r, &ok);
    if (!ok) return;
    QJsonArray arr = d.isArray() ? d.array() : d.object().value("engines").toArray();
    m_enginesTable->setRowCount(0);
    for (const QJsonValue& v : arr) {
        QJsonObject o = v.toObject();
        const QString name = o.value("name").toString();
        const bool enabled = o.value("enabled").toBool();
        int row = m_enginesTable->rowCount();
        m_enginesTable->insertRow(row);

        auto* nameItem = new QTableWidgetItem(name);
        QFont f = nameItem->font(); f.setBold(true); nameItem->setFont(f);
        m_enginesTable->setItem(row, 0, nameItem);
        m_enginesTable->setItem(row, 1, new QTableWidgetItem(o.value("description").toString()));

        // A button that flips the engine's state.
        auto* btn = new QPushButton(enabled ? "ON  (click to disable)" : "OFF (click to enable)");
        btn->setStyleSheet(enabled
            ? "background:#1e7e34; color:white; padding:3px 10px;"
            : "background:#6c757d; color:white; padding:3px 10px;");
        const bool target = !enabled;
        connect(btn, &QPushButton::clicked, this, [this, name, target]() {
            toggleEngine(name, target);
        });
        m_enginesTable->setCellWidget(row, 2, btn);
    }
}

void SentinelGui::toggleEngine(const QString& name, bool enabled)
{
    QJsonObject body{{"name", name}, {"enabled", enabled}};
    post("/api/v1/engines", QJsonDocument(body).toJson(), [this](QNetworkReply* r) {
        if (r->error() != QNetworkReply::NoError)
            statusBar()->showMessage("Engine toggle failed: " + r->errorString(), 4000);
        // Refresh the engine list to reflect the new state.
        get("/api/v1/engines", [this](QNetworkReply* rr){ onEnginesReply(rr); });
    });
}

QWidget* SentinelGui::buildDownloadsTab()
{
    auto* w = new QWidget;
    auto* lay = new QVBoxLayout(w);
    auto* note = new QLabel(
        "Inspected downloads and quarantine (GET /api/v1/downloads). Files held "
        "or quarantined can be RELEASED back to their original location or "
        "permanently DELETED. Release requires an admin API key.");
    note->setWordWrap(true);
    note->setStyleSheet("color:#777;");
    lay->addWidget(note);

    m_downloadsTable = new QTableWidget(0, 7);
    m_downloadsTable->setHorizontalHeaderLabels(
        {"File","Score","Verdict","Reason","Detected","Quarantined?","Actions"});
    m_downloadsTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    m_downloadsTable->horizontalHeader()->setSectionResizeMode(3, QHeaderView::Stretch);
    m_downloadsTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    lay->addWidget(m_downloadsTable, 1);
    return w;
}

void SentinelGui::onDownloadsReply(QNetworkReply* r)
{
    bool ok = false; QJsonDocument d = readJson(r, &ok);
    if (!ok || !m_downloadsTable) return;
    QJsonArray arr = d.object().value("downloads").toArray();
    m_downloadsTable->setRowCount(0);
    for (const QJsonValue& v : arr) {
        QJsonObject o = v.toObject();
        const QString id      = o.value("id").toString();
        const QString verdict = o.value("verdict").toString();
        const bool inQ        = o.value("in_quarantine").toBool();
        int row = m_downloadsTable->rowCount();
        m_downloadsTable->insertRow(row);
        m_downloadsTable->setItem(row, 0, new QTableWidgetItem(o.value("file_name").toString()));
        m_downloadsTable->setItem(row, 1, new QTableWidgetItem(
            QString::number(o.value("score").toDouble(), 'f', 2)));
        auto* vItem = new QTableWidgetItem(verdict);
        if (verdict == "QUARANTINED" || verdict == "BLOCKED" || verdict == "MALICIOUS_AUTO_REMOVED")
            vItem->setForeground(QBrush(QColor("#e74c3c")));
        else if (verdict == "MONITOR")
            vItem->setForeground(QBrush(QColor("#f39c12")));
        else
            vItem->setForeground(QBrush(QColor("#2ecc71")));
        m_downloadsTable->setItem(row, 2, vItem);
        // Verdict reason + per-engine findings (hover to see what each engine found).
        QStringList findings;
        for (const QJsonValue& f : o.value("engine_findings").toArray()) findings << f.toString();
        auto* reasonItem = new QTableWidgetItem(o.value("verdict_reason").toString());
        if (!findings.isEmpty())
            reasonItem->setToolTip("Engine findings:\n• " + findings.join("\n• "));
        m_downloadsTable->setItem(row, 3, reasonItem);
        m_downloadsTable->setItem(row, 4, new QTableWidgetItem(o.value("detected_at").toString()));
        m_downloadsTable->setItem(row, 5, new QTableWidgetItem(inQ ? "yes" : "no"));
        if (inQ) {
            auto* cell = new QWidget;
            auto* h = new QHBoxLayout(cell);
            h->setContentsMargins(2,2,2,2);
            auto* rel = new QPushButton("Release");
            rel->setStyleSheet("background:#1e7e34; color:white; padding:3px 8px;");
            connect(rel, &QPushButton::clicked, this, [this, id]{ releaseDownload(id); });
            auto* del = new QPushButton("Delete");
            del->setStyleSheet("background:#c82333; color:white; padding:3px 8px;");
            connect(del, &QPushButton::clicked, this, [this, id]{ deleteDownload(id); });
            h->addWidget(rel); h->addWidget(del);
            m_downloadsTable->setCellWidget(row, 6, cell);
        }
    }
}

void SentinelGui::releaseDownload(const QString& id)
{
    QJsonObject body{{"id", id}};
    post("/api/v1/downloads/release", QJsonDocument(body).toJson(), [this](QNetworkReply* r) {
        if (r->error() != QNetworkReply::NoError)
            statusBar()->showMessage("Release failed: " + QString::fromUtf8(r->readAll()), 6000);
        else
            statusBar()->showMessage("File released back to its original location.", 4000);
        get("/api/v1/downloads", [this](QNetworkReply* rr){ onDownloadsReply(rr); });
    });
}

void SentinelGui::deleteDownload(const QString& id)
{
    QJsonObject body{{"id", id}};
    post("/api/v1/downloads/delete", QJsonDocument(body).toJson(), [this](QNetworkReply* r) {
        if (r->error() != QNetworkReply::NoError)
            statusBar()->showMessage("Delete failed: " + QString::fromUtf8(r->readAll()), 6000);
        else
            statusBar()->showMessage("Quarantined file deleted.", 4000);
        get("/api/v1/downloads", [this](QNetworkReply* rr){ onDownloadsReply(rr); });
    });
}

// ───────────────────────── Geo tab ─────────────────────────
QWidget* SentinelGui::buildGeoTab()
{
    auto* w = new QWidget;
    auto* lay = new QVBoxLayout(w);
    m_geoInfo = new QLabel("GeoBlocker — country-based blocking (GET/POST /api/v1/geo).");
    m_geoInfo->setWordWrap(true);
    m_geoInfo->setStyleSheet("color:#777;");
    lay->addWidget(m_geoInfo);

    auto* row = new QWidget; auto* rl = new QHBoxLayout(row); rl->setContentsMargins(0,0,0,0);
    m_geoCountry = new QLineEdit; m_geoCountry->setPlaceholderText("Country code, e.g. CN, RU, KP");
    m_geoCountry->setMaxLength(2); m_geoCountry->setMaximumWidth(220);
    auto* blockBtn = new QPushButton("Block country");
    blockBtn->setStyleSheet("background:#c82333; color:white; padding:4px 10px;");
    auto* allowBtn = new QPushButton("Allow country");
    allowBtn->setStyleSheet("background:#1e7e34; color:white; padding:4px 10px;");
    connect(blockBtn, &QPushButton::clicked, this, [this]{ geoAction("block", m_geoCountry->text().trimmed().toUpper()); });
    connect(allowBtn, &QPushButton::clicked, this, [this]{ geoAction("allow", m_geoCountry->text().trimmed().toUpper()); });
    rl->addWidget(new QLabel("Country:")); rl->addWidget(m_geoCountry);
    rl->addWidget(blockBtn); rl->addWidget(allowBtn); rl->addStretch();
    lay->addWidget(row);

    m_geoTable = new QTableWidget(0, 2);
    m_geoTable->setHorizontalHeaderLabels({"Blocked country","Action"});
    m_geoTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    m_geoTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    lay->addWidget(m_geoTable, 1);
    return w;
}

void SentinelGui::onGeoReply(QNetworkReply* r)
{
    bool ok = false; QJsonDocument d = readJson(r, &ok);
    if (!ok || !m_geoTable) return;
    QJsonObject o = d.object();
    const QString src = o.value("database_source").toString();
    m_geoInfo->setText(QString("GeoBlocker — DB source: %1 | ranges: %2 | lookups: %3 | blocked hits: %4%5")
        .arg(src.isEmpty() ? "unknown" : src)
        .arg(o.value("entries").toInt())
        .arg(o.value("lookups").toInt())
        .arg(o.value("blocked_total").toInt())
        .arg(src == "builtin-stub" ? "   ⚠ stub DB — run 'update-db' or wait for auto-download" : ""));
    QJsonArray arr = o.value("blocked_countries").toArray();
    m_geoTable->setRowCount(0);
    for (const QJsonValue& v : arr) {
        const QString cc = v.toString();
        int row = m_geoTable->rowCount(); m_geoTable->insertRow(row);
        m_geoTable->setItem(row, 0, new QTableWidgetItem(cc));
        auto* unb = new QPushButton("Unblock");
        unb->setStyleSheet("background:#1e7e34; color:white; padding:2px 8px;");
        connect(unb, &QPushButton::clicked, this, [this, cc]{ geoAction("allow", cc); });
        m_geoTable->setCellWidget(row, 1, unb);
    }
}

void SentinelGui::geoAction(const QString& action, const QString& country)
{
    if (country.size() != 2) { statusBar()->showMessage("Enter a 2-letter country code.", 4000); return; }
    QJsonObject body{{"action", action}, {"country", country}};
    post("/api/v1/geo", QJsonDocument(body).toJson(), [this](QNetworkReply* r){
        if (r->error() != QNetworkReply::NoError)
            statusBar()->showMessage("Geo update failed: " + QString::fromUtf8(r->readAll()), 6000);
        get("/api/v1/geo", [this](QNetworkReply* rr){ onGeoReply(rr); });
    });
}

// ───────────────────────── DNS tab ─────────────────────────
QWidget* SentinelGui::buildDnsTab()
{
    auto* w = new QWidget;
    auto* lay = new QVBoxLayout(w);
    m_dnsInfo = new QLabel("DNS firewall — domain blocking + query log (GET/POST /api/v1/dns).");
    m_dnsInfo->setWordWrap(true);
    m_dnsInfo->setStyleSheet("color:#777;");
    lay->addWidget(m_dnsInfo);

    auto* row = new QWidget; auto* rl = new QHBoxLayout(row); rl->setContentsMargins(0,0,0,0);
    m_dnsDomain = new QLineEdit; m_dnsDomain->setPlaceholderText("domain, e.g. evil.example.com");
    auto* blockBtn = new QPushButton("Block");
    blockBtn->setStyleSheet("background:#c82333; color:white; padding:4px 10px;");
    auto* unblockBtn = new QPushButton("Unblock");
    unblockBtn->setStyleSheet("background:#1e7e34; color:white; padding:4px 10px;");
    connect(blockBtn,   &QPushButton::clicked, this, [this]{ dnsAction("block",   m_dnsDomain->text().trimmed().toLower()); });
    connect(unblockBtn, &QPushButton::clicked, this, [this]{ dnsAction("unblock", m_dnsDomain->text().trimmed().toLower()); });
    rl->addWidget(new QLabel("Domain:")); rl->addWidget(m_dnsDomain, 1);
    rl->addWidget(blockBtn); rl->addWidget(unblockBtn);
    lay->addWidget(row);

    m_dnsTable = new QTableWidget(0, 5);
    m_dnsTable->setHorizontalHeaderLabels({"Query","Type","Source","Blocked","Reason"});
    m_dnsTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    m_dnsTable->horizontalHeader()->setSectionResizeMode(4, QHeaderView::Stretch);
    m_dnsTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    lay->addWidget(m_dnsTable, 1);
    return w;
}

void SentinelGui::onDnsReply(QNetworkReply* r)
{
    bool ok = false; QJsonDocument d = readJson(r, &ok);
    if (!ok || !m_dnsTable) return;
    QJsonObject o = d.object();
    m_dnsInfo->setText(QString("DNS firewall — queries: %1 | blocked: %2 | DGA flagged: %3 | blocklist: %4")
        .arg(o.value("queries_total").toInt())
        .arg(o.value("queries_blocked").toInt())
        .arg(o.value("dga_detected").toInt())
        .arg(o.value("blocklist_size").toInt() + o.value("dynamic_blocks").toInt()));
    QJsonArray arr = o.value("recent_queries").toArray();
    m_dnsTable->setRowCount(0);
    for (const QJsonValue& v : arr) {
        QJsonObject q = v.toObject();
        int row = m_dnsTable->rowCount(); m_dnsTable->insertRow(row);
        m_dnsTable->setItem(row, 0, new QTableWidgetItem(q.value("qname").toString()));
        m_dnsTable->setItem(row, 1, new QTableWidgetItem(q.value("qtype").toString()));
        m_dnsTable->setItem(row, 2, new QTableWidgetItem(q.value("src_ip").toString()));
        auto* b = new QTableWidgetItem(q.value("blocked").toBool() ? "yes" : "no");
        if (q.value("blocked").toBool()) b->setForeground(QBrush(QColor("#e74c3c")));
        m_dnsTable->setItem(row, 3, b);
        m_dnsTable->setItem(row, 4, new QTableWidgetItem(q.value("block_reason").toString()));
    }
}

void SentinelGui::dnsAction(const QString& action, const QString& domain)
{
    if (domain.isEmpty()) { statusBar()->showMessage("Enter a domain.", 4000); return; }
    QJsonObject body{{"action", action}, {"domain", domain}, {"reason", "manual via GUI"}};
    post("/api/v1/dns", QJsonDocument(body).toJson(), [this](QNetworkReply* r){
        if (r->error() != QNetworkReply::NoError)
            statusBar()->showMessage("DNS update failed: " + QString::fromUtf8(r->readAll()), 6000);
        get("/api/v1/dns", [this](QNetworkReply* rr){ onDnsReply(rr); });
    });
}

// ───────────────────────── Honeypot tab ─────────────────────────
QWidget* SentinelGui::buildHoneypotTab()
{
    auto* w = new QWidget;
    auto* lay = new QVBoxLayout(w);
    m_honeypotInfo = new QLabel("Honeypot — decoy services capturing attacker activity (GET /api/v1/honeypot).");
    m_honeypotInfo->setWordWrap(true);
    m_honeypotInfo->setStyleSheet("color:#777;");
    lay->addWidget(m_honeypotInfo);

    m_honeypotTable = new QTableWidget(0, 6);
    m_honeypotTable->setHorizontalHeaderLabels({"Attacker IP","Services","Connections","Creds tried","Blocked","Last seen"});
    m_honeypotTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_honeypotTable->horizontalHeader()->setSectionResizeMode(5, QHeaderView::Stretch);
    m_honeypotTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    lay->addWidget(m_honeypotTable, 1);
    return w;
}

void SentinelGui::onHoneypotReply(QNetworkReply* r)
{
    bool ok = false; QJsonDocument d = readJson(r, &ok);
    if (!ok || !m_honeypotTable) return;
    QJsonObject o = d.object();
    m_honeypotInfo->setText(QString("Honeypot — total hits: %1 | unique attackers: %2 | auto-blocked: %3 | active listeners: %4")
        .arg(o.value("total_hits").toInt())
        .arg(o.value("unique_attackers").toInt())
        .arg(o.value("total_auto_blocks").toInt())
        .arg(o.value("active_listeners").toInt()));
    QJsonArray arr = o.value("attackers").toArray();
    m_honeypotTable->setRowCount(0);
    for (const QJsonValue& v : arr) {
        QJsonObject a = v.toObject();
        int row = m_honeypotTable->rowCount(); m_honeypotTable->insertRow(row);
        m_honeypotTable->setItem(row, 0, new QTableWidgetItem(a.value("src_ip").toString()));
        m_honeypotTable->setItem(row, 1, new QTableWidgetItem(QString::number(a.value("services_probed").toInt())));
        m_honeypotTable->setItem(row, 2, new QTableWidgetItem(QString::number(a.value("total_connections").toInt())));
        m_honeypotTable->setItem(row, 3, new QTableWidgetItem(QString::number(a.value("credentials_attempted").toInt())));
        auto* b = new QTableWidgetItem(a.value("blocked").toBool() ? "yes" : "no");
        if (a.value("blocked").toBool()) b->setForeground(QBrush(QColor("#e74c3c")));
        m_honeypotTable->setItem(row, 4, b);
        m_honeypotTable->setItem(row, 5, new QTableWidgetItem(a.value("last_seen").toString()));
    }
}

// ───────────────────────── Recon (pre-attack early warning) tab ─────────────
QWidget* SentinelGui::buildReconTab()
{
    auto* w = new QWidget;
    auto* lay = new QVBoxLayout(w);
    m_reconInfo = new QLabel("Recon early warning — scores how close each source is to "
                             "attacking (port sweeps, vuln probes, scanner fingerprints, "
                             "enumeration) BEFORE exploitation (GET /api/v1/recon).");
    m_reconInfo->setWordWrap(true);
    m_reconInfo->setStyleSheet("color:#777;");
    lay->addWidget(m_reconInfo);

    m_reconTable = new QTableWidget(0, 8);
    m_reconTable->setHorizontalHeaderLabels(
        {"Source IP","Imminence","Tier","Ports","Vuln probes","Scanner FP","Techniques","Last seen"});
    m_reconTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_reconTable->horizontalHeader()->setSectionResizeMode(6, QHeaderView::Stretch);
    m_reconTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    lay->addWidget(m_reconTable, 1);
    return w;
}

void SentinelGui::onReconReply(QNetworkReply* r)
{
    bool ok = false; QJsonDocument d = readJson(r, &ok);
    if (!ok || !m_reconTable) return;
    QJsonObject o = d.object();
    m_reconInfo->setText(QString("Recon early warning — tracked sources: %1 | alerts: %2 | "
                                 "attack-imminent: %3 | thresholds observe/confirm/imminent = %4/%5/%6")
        .arg(o.value("tracked_sources").toInt())
        .arg(o.value("total_alerts").toVariant().toLongLong())
        .arg(o.value("attack_imminent").toVariant().toLongLong())
        .arg(o.value("observe_threshold").toDouble(), 0, 'f', 2)
        .arg(o.value("confirm_threshold").toDouble(), 0, 'f', 2)
        .arg(o.value("imminent_threshold").toDouble(), 0, 'f', 2));
    QJsonArray arr = o.value("profiles").toArray();
    m_reconTable->setRowCount(0);
    for (const QJsonValue& v : arr) {
        QJsonObject p = v.toObject();
        const QString tier = p.value("tier").toString();
        int row = m_reconTable->rowCount(); m_reconTable->insertRow(row);
        m_reconTable->setItem(row, 0, new QTableWidgetItem(p.value("src_ip").toString()));
        m_reconTable->setItem(row, 1, new QTableWidgetItem(QString::number(p.value("imminence").toDouble(), 'f', 2)));
        auto* tItem = new QTableWidgetItem(tier);
        if      (tier == "ATTACK_IMMINENT") tItem->setForeground(QBrush(QColor("#e74c3c")));
        else if (tier == "RECON_CONFIRMED") tItem->setForeground(QBrush(QColor("#e67e22")));
        else if (tier == "OBSERVING")       tItem->setForeground(QBrush(QColor("#f1c40f")));
        m_reconTable->setItem(row, 2, tItem);
        m_reconTable->setItem(row, 3, new QTableWidgetItem(QString::number(p.value("distinct_ports").toInt())));
        m_reconTable->setItem(row, 4, new QTableWidgetItem(QString::number(p.value("vuln_probe_hits").toInt())));
        m_reconTable->setItem(row, 5, new QTableWidgetItem(QString::number(p.value("scanner_fp_hits").toInt())));
        QStringList techs;
        for (const QJsonValue& t : p.value("techniques").toArray()) techs << t.toString();
        m_reconTable->setItem(row, 6, new QTableWidgetItem(techs.join(", ")));
        m_reconTable->setItem(row, 7, new QTableWidgetItem(p.value("last_seen").toString()));
    }
}

// ───────────────────────── Devices (endpoint monitoring) tab ────────────────
QWidget* SentinelGui::buildDevicesTab()
{
    auto* w = new QWidget;
    auto* lay = new QVBoxLayout(w);
    m_devicesInfo = new QLabel("Connected devices — per-device processes, connections, "
                               "uploads and anomalies (GET /api/v1/devices). Devices with a "
                               "host agent report PIDs/cookies/files; others are monitored by "
                               "network flow. Non-allowed connections are flagged and AI-checked.");
    m_devicesInfo->setWordWrap(true);
    m_devicesInfo->setStyleSheet("color:#777;");
    lay->addWidget(m_devicesInfo);

    m_devicesTable = new QTableWidget(0, 8);
    m_devicesTable->setHorizontalHeaderLabels(
        {"Device IP","Hostname","OS","Agent","Procs","Conns","Risk","Anomalies"});
    m_devicesTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_devicesTable->horizontalHeader()->setSectionResizeMode(7, QHeaderView::Stretch);
    m_devicesTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    lay->addWidget(m_devicesTable, 1);
    return w;
}

void SentinelGui::onDevicesReply(QNetworkReply* r)
{
    bool ok = false; QJsonDocument d = readJson(r, &ok);
    if (!ok || !m_devicesTable) return;
    QJsonObject o = d.object();
    m_devicesInfo->setText(QString("Devices: %1 | with agent: %2 | isolated: %3 | at-risk: %4 | "
                                   "telemetry received: %5")
        .arg(o.value("devices").toInt())
        .arg(o.value("agented_devices").toInt())
        .arg(o.value("isolated_devices").toInt())
        .arg(o.value("at_risk_devices").toInt())
        .arg(o.value("telemetry_received").toVariant().toLongLong()));
    QJsonArray arr = o.value("devices").toArray();
    m_devicesTable->setRowCount(0);
    for (const QJsonValue& v : arr) {
        QJsonObject p = v.toObject();
        const double risk = p.value("risk").toDouble();
        int row = m_devicesTable->rowCount(); m_devicesTable->insertRow(row);
        auto* ipItem = new QTableWidgetItem(p.value("ip").toString());
        if (p.value("isolated").toBool()) ipItem->setForeground(QBrush(QColor("#e74c3c")));
        m_devicesTable->setItem(row, 0, ipItem);
        m_devicesTable->setItem(row, 1, new QTableWidgetItem(p.value("hostname").toString()));
        m_devicesTable->setItem(row, 2, new QTableWidgetItem(p.value("os").toString()));
        m_devicesTable->setItem(row, 3, new QTableWidgetItem(p.value("has_agent").toBool() ? "yes" : "flow-only"));
        m_devicesTable->setItem(row, 4, new QTableWidgetItem(QString::number(p.value("process_count").toInt())));
        m_devicesTable->setItem(row, 5, new QTableWidgetItem(QString::number(p.value("connection_count").toInt())));
        auto* riskItem = new QTableWidgetItem(QString::number(risk, 'f', 2));
        if      (risk >= 0.7) riskItem->setForeground(QBrush(QColor("#e74c3c")));
        else if (risk >= 0.4) riskItem->setForeground(QBrush(QColor("#e67e22")));
        m_devicesTable->setItem(row, 6, riskItem);
        QStringList anoms;
        for (const QJsonValue& a : p.value("anomalies").toArray()) anoms << a.toString();
        m_devicesTable->setItem(row, 7, new QTableWidgetItem(anoms.join("; ")));
    }
}

// ───────────────────────── Gateway tab ─────────────────────────
QString SentinelGui::runGatewayCmd(const QStringList& args)
{
    // All privileged gateway ops go through the one sudoers-allowed helper.
    QProcess p;
    QStringList full;
    full << "-n" << "/usr/local/sbin/sentinel" << "gateway" << args;
    p.start("sudo", full);
    if (!p.waitForStarted(2500))
        return "(could not launch `sentinel gateway` — this control works on the appliance itself)";
    p.waitForFinished(9000);
    const QString out = QString::fromUtf8(p.readAllStandardOutput());
    const QString err = QString::fromUtf8(p.readAllStandardError());
    return out + (err.trimmed().isEmpty() ? QString() : ("\n" + err));
}

QWidget* SentinelGui::buildFleetTab()
{
    auto* w = new QWidget;
    auto* lay = new QVBoxLayout(w);

    auto* info = new QLabel(
        "Central management — enroll this appliance with a SentinelManager so a fleet console can see its "
        "health and push policy. SAFETY: received policy is applied ONLY if you opt in below, ONLY for an "
        "allow-list of settings, and ONLY in ways that TIGHTEN security (enable engines, add SIEM targets) — "
        "it can never disable a protection or add an allow/bypass rule.");
    info->setWordWrap(true); info->setStyleSheet("color:#777;");
    lay->addWidget(info);

    auto* cfg = new QGroupBox("Manager connection");
    auto* g = new QGridLayout(cfg);
    g->addWidget(new QLabel("Manager URL:"), 0, 0);
    m_fleetUrl = new QLineEdit; m_fleetUrl->setPlaceholderText("https://manager.gov.local:9700");
    g->addWidget(m_fleetUrl, 0, 1);
    g->addWidget(new QLabel("Enrollment token:"), 1, 0);
    m_fleetToken = new QLineEdit; m_fleetToken->setEchoMode(QLineEdit::Password);
    m_fleetToken->setPlaceholderText("one-time token from the manager");
    g->addWidget(m_fleetToken, 1, 1);
    m_fleetVerify = new QCheckBox("Verify manager TLS certificate (recommended)");
    m_fleetVerify->setChecked(true);
    g->addWidget(m_fleetVerify, 2, 1);
    auto* enrollBtn = new QPushButton("Enroll / reconnect");
    enrollBtn->setStyleSheet("QPushButton{background:#1f6feb;color:#fff;font-weight:bold;padding:5px 12px;border-radius:3px;}");
    g->addWidget(enrollBtn, 3, 1);
    lay->addWidget(cfg);

    auto* applyBox = new QGroupBox("Remote policy (default OFF — safest)");
    auto* ag = new QVBoxLayout(applyBox);
    m_fleetApply = new QCheckBox("Accept & apply fleet policy — tighten-only, allow-listed, audited");
    ag->addWidget(m_fleetApply);
    lay->addWidget(applyBox);

    connect(enrollBtn, &QPushButton::clicked, this, [this]() {
        if (m_fleetUrl->text().trimmed().isEmpty()) {
            QMessageBox::information(this, "Fleet", "Manager URL required."); return; }
        const QJsonObject b{
            {"manager_url", m_fleetUrl->text().trimmed()},
            {"token",       m_fleetToken->text()},
            {"verify_tls",  m_fleetVerify->isChecked()},
        };
        post("/api/v1/fleet/config", QJsonDocument(b).toJson(QJsonDocument::Compact),
             [this](QNetworkReply* r) {
                 QMessageBox::information(this, "Fleet", r->error() == QNetworkReply::NoError
                     ? "Enrollment requested. Watch status below." : "Request failed.");
                 m_fleetToken->clear();
                 refreshFleet();
             });
    });
    connect(m_fleetApply, &QCheckBox::toggled, this, [this](bool on) {
        post("/api/v1/fleet/apply", QJsonDocument(QJsonObject{{"enabled", on}}).toJson(QJsonDocument::Compact),
             [this](QNetworkReply*) { refreshFleet(); });
    });

    auto* refrBtn = new QPushButton("Refresh");
    connect(refrBtn, &QPushButton::clicked, this, &SentinelGui::refreshFleet);
    lay->addWidget(refrBtn);

    m_fleetStatus = new QTextEdit; m_fleetStatus->setReadOnly(true);
    m_fleetStatus->setStyleSheet("font-family:monospace; font-size:11px; background:#1e1e1e; color:#ddd;");
    lay->addWidget(m_fleetStatus, 1);

    QTimer::singleShot(300, this, &SentinelGui::refreshFleet);
    return w;
}

void SentinelGui::refreshFleet()
{
    if (!m_fleetStatus) return;
    get("/api/v1/fleet", [this](QNetworkReply* r) {
        if (r->error() != QNetworkReply::NoError) {
            m_fleetStatus->setPlainText("Fleet: offline / not configured."); return;
        }
        const QJsonObject o = QJsonDocument::fromJson(r->readAll()).object();
        if (m_fleetApply) {   // sync without retriggering the toggled handler
            m_fleetApply->blockSignals(true);
            m_fleetApply->setChecked(o.value("apply_enabled").toBool());
            m_fleetApply->blockSignals(false);
        }
        auto yn = [](bool b){ return QString(b ? "yes" : "no"); };
        QString s;
        s += "configured : " + yn(o.value("configured").toBool()) + "\n";
        s += "manager    : " + o.value("manager_url").toString() + "\n";
        s += "enrolled   : " + yn(o.value("enrolled").toBool()) + "\n";
        s += "appliance  : " + o.value("appliance_id").toString() + "\n";
        s += "verify TLS : " + yn(o.value("verify_tls").toBool()) + "\n";
        s += "heartbeats : " + QString::number(o.value("heartbeats_sent").toInt()) + " sent, "
                             + QString::number(o.value("heartbeats_failed").toInt()) + " failed\n";
        s += "last seen  : " + o.value("last_contact").toString() + "\n";
        s += "apply gate : " + QString(o.value("apply_enabled").toBool() ? "ON (tighten-only)"
                                                                         : "OFF (receive + log only)") + "\n";
        const QJsonObject lp = o.value("last_policy").toObject();
        if (!lp.isEmpty()) {
            s += "\nlast policy: " + lp.value("policy_id").toString()
               + (lp.value("applied").toBool() ? "  [APPLIED]" : "  [not applied]") + "\n";
            auto list = [&](const char* k) {
                QStringList items; for (const QJsonValue& v : lp.value(k).toArray()) items << v.toString();
                return items.join(", ");
            };
            if (!lp.value("applied_items").toArray().isEmpty())  s += "  applied : " + list("applied_items")  + "\n";
            if (!lp.value("rejected_items").toArray().isEmpty()) s += "  rejected: " + list("rejected_items") + "\n";
            if (!lp.value("deferred_items").toArray().isEmpty()) s += "  deferred: " + list("deferred_items") + "\n";
            if (lp.contains("reason")) s += "  reason  : " + lp.value("reason").toString() + "\n";
        }
        m_fleetStatus->setPlainText(s);
    });
}

QWidget* SentinelGui::buildSiemTab()
{
    auto* w = new QWidget;
    auto* lay = new QVBoxLayout(w);

    auto* info = new QLabel(
        "SIEM forwarding — stream alerts and security events to your SIEM (Syslog/TLS, "
        "Elasticsearch, Splunk HEC, or a JSON webhook). Targets persist to "
        "/etc/sentinel/siem.json (0600). With no target configured, events are generated but not forwarded.");
    info->setWordWrap(true);
    info->setStyleSheet("color:#777;");
    lay->addWidget(info);

    m_siemStats = new QLabel("…");
    m_siemStats->setStyleSheet("font-weight:bold;");
    lay->addWidget(m_siemStats);

    m_siemTable = new QTableWidget(0, 6);
    m_siemTable->setHorizontalHeaderLabels({"Name","Protocol","Host","Port","Index","Key"});
    m_siemTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
    m_siemTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_siemTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    lay->addWidget(m_siemTable, 1);

    auto* cfg = new QGroupBox("Add / update target");
    auto* g = new QGridLayout(cfg);
    g->addWidget(new QLabel("Name:"), 0, 0);
    m_siemName = new QLineEdit; m_siemName->setPlaceholderText("corp-splunk");
    g->addWidget(m_siemName, 0, 1);
    g->addWidget(new QLabel("Protocol:"), 0, 2);
    m_siemProto = new QComboBox;
    m_siemProto->addItems({"syslog_udp","syslog_tls","elasticsearch","splunk_hec","webhook_json"});
    g->addWidget(m_siemProto, 0, 3);
    g->addWidget(new QLabel("Host:"), 1, 0);
    m_siemHost = new QLineEdit; m_siemHost->setPlaceholderText("siem.gov.local");
    g->addWidget(m_siemHost, 1, 1);
    g->addWidget(new QLabel("Port:"), 1, 2);
    m_siemPort = new QLineEdit; m_siemPort->setPlaceholderText("514 / 6514 / 9200 / 8088");
    g->addWidget(m_siemPort, 1, 3);
    g->addWidget(new QLabel("API key / token:"), 2, 0);
    m_siemKey = new QLineEdit; m_siemKey->setEchoMode(QLineEdit::Password);
    m_siemKey->setPlaceholderText("Splunk HEC token / ES api key (optional)");
    g->addWidget(m_siemKey, 2, 1);
    g->addWidget(new QLabel("Index:"), 2, 2);
    m_siemIndex = new QLineEdit; m_siemIndex->setPlaceholderText("sentinel-alerts");
    g->addWidget(m_siemIndex, 2, 3);
    lay->addWidget(cfg);

    auto* btns = new QWidget; auto* bl = new QHBoxLayout(btns); bl->setContentsMargins(0,0,0,0);
    auto* addBtn  = new QPushButton("Add / update target");
    addBtn->setStyleSheet("QPushButton{background:#27ae60;color:#fff;font-weight:bold;padding:5px 12px;border-radius:3px;}");
    auto* delBtn  = new QPushButton("Remove selected");
    auto* testBtn = new QPushButton("Send test alert");
    auto* refrBtn = new QPushButton("Refresh");
    bl->addWidget(addBtn); bl->addWidget(delBtn); bl->addSpacing(16); bl->addWidget(testBtn);
    bl->addStretch(); bl->addWidget(refrBtn);
    lay->addWidget(btns);

    connect(addBtn, &QPushButton::clicked, this, [this]() {
        if (m_siemName->text().trimmed().isEmpty() || m_siemHost->text().trimmed().isEmpty()) {
            QMessageBox::information(this, "SIEM", "Name and host are required."); return;
        }
        QJsonObject t{
            {"name",     m_siemName->text().trimmed()},
            {"protocol", m_siemProto->currentText()},
            {"host",     m_siemHost->text().trimmed()},
            {"port",     m_siemPort->text().trimmed().toInt()},
            {"api_key",  m_siemKey->text()},
        };
        if (!m_siemIndex->text().trimmed().isEmpty()) t["index"] = m_siemIndex->text().trimmed();
        post("/api/v1/siem/targets", QJsonDocument(t).toJson(QJsonDocument::Compact),
             [this](QNetworkReply* r) {
                 const QByteArray b = r->readAll();
                 if (r->error() != QNetworkReply::NoError)
                     QMessageBox::warning(this, "SIEM", "Failed: " + QString::fromUtf8(b));
                 else {
                     m_siemName->clear(); m_siemHost->clear(); m_siemPort->clear();
                     m_siemKey->clear();  m_siemIndex->clear();
                     refreshSiem();
                 }
             });
    });
    connect(delBtn, &QPushButton::clicked, this, [this]() {
        int row = m_siemTable->currentRow();
        if (row < 0 || !m_siemTable->item(row, 0)) {
            QMessageBox::information(this, "SIEM", "Select a target row first."); return;
        }
        const QString name = m_siemTable->item(row, 0)->text();
        post("/api/v1/siem/targets/remove",
             QJsonDocument(QJsonObject{{"name", name}}).toJson(QJsonDocument::Compact),
             [this](QNetworkReply*) { refreshSiem(); });
    });
    connect(testBtn, &QPushButton::clicked, this, [this]() {
        post("/api/v1/siem/test", "{}", [this](QNetworkReply* r) {
            QMessageBox::information(this, "SIEM",
                r->error() == QNetworkReply::NoError
                    ? "Test alert queued. Check your SIEM and the Forwarded/Failed counters."
                    : "Failed to send test alert.");
            refreshSiem();
        });
    });
    connect(refrBtn, &QPushButton::clicked, this, &SentinelGui::refreshSiem);

    QTimer::singleShot(300, this, &SentinelGui::refreshSiem);
    return w;
}

void SentinelGui::refreshSiem()
{
    if (!m_siemTable) return;
    get("/api/v1/siem", [this](QNetworkReply* r) {
        if (r->error() != QNetworkReply::NoError) {
            if (m_siemStats) m_siemStats->setText("SIEM: offline");
            return;
        }
        const QJsonObject o  = QJsonDocument::fromJson(r->readAll()).object();
        const QJsonObject st = o.value("stats").toObject();
        const QJsonArray targets = o.value("targets").toArray();
        if (m_siemStats)
            m_siemStats->setText(QString("Forwarded: %1   ·   Failed: %2   ·   Queue: %3   ·   Targets: %4")
                .arg(st.value("sent").toVariant().toString(),
                     st.value("failed").toVariant().toString(),
                     st.value("queue_depth").toVariant().toString())
                .arg(targets.size()));
        m_siemTable->setRowCount(0);
        for (const QJsonValue& v : targets) {
            const QJsonObject t = v.toObject();
            int row = m_siemTable->rowCount();
            m_siemTable->insertRow(row);
            m_siemTable->setItem(row, 0, new QTableWidgetItem(t.value("name").toString()));
            m_siemTable->setItem(row, 1, new QTableWidgetItem(t.value("protocol").toString()
                                          + (t.value("enabled").toBool() ? "" : " (off)")));
            m_siemTable->setItem(row, 2, new QTableWidgetItem(t.value("host").toString()));
            m_siemTable->setItem(row, 3, new QTableWidgetItem(QString::number(t.value("port").toInt())));
            m_siemTable->setItem(row, 4, new QTableWidgetItem(t.value("index").toString()));
            m_siemTable->setItem(row, 5, new QTableWidgetItem(t.value("has_key").toBool() ? "key set" : "—"));
        }
    });
}

QWidget* SentinelGui::buildGatewayTab()
{
    auto* w = new QWidget;
    auto* lay = new QVBoxLayout(w);

    auto* info = new QLabel(
        "Transparent inline gateway — route a LAN segment through this firewall so every "
        "HTTP/HTTPS download is scanned in transit (squid intercept → ICAP → engine), "
        "malware is blocked before it reaches the device. Controls the local appliance.");
    info->setWordWrap(true);
    info->setStyleSheet("color:#777;");
    lay->addWidget(info);

    m_gwBanner = new QLabel("");
    m_gwBanner->setWordWrap(true);
    m_gwBanner->setStyleSheet("font-weight:bold;");
    lay->addWidget(m_gwBanner);

    // ── config row ──
    auto* cfg = new QGroupBox("Configuration");
    auto* g = new QGridLayout(cfg);
    g->addWidget(new QLabel("WAN (uplink):"), 0, 0);
    m_gwWan = new QLineEdit; m_gwWan->setPlaceholderText("auto (default-route iface) or eth0");
    g->addWidget(m_gwWan, 0, 1);
    g->addWidget(new QLabel("LAN (protected):"), 1, 0);
    m_gwLan = new QLineEdit; m_gwLan->setPlaceholderText("eth1");
    g->addWidget(m_gwLan, 1, 1);
    g->addWidget(new QLabel("LAN address/CIDR:"), 2, 0);
    m_gwCidr = new QLineEdit; m_gwCidr->setPlaceholderText("10.10.10.1/24");
    g->addWidget(m_gwCidr, 2, 1);
    auto* saveBtn = new QPushButton("Save config");
    connect(saveBtn, &QPushButton::clicked, this, [this]() {
        if (!m_gwWan->text().trimmed().isEmpty())  runGatewayCmd({"set","WAN_IF",  m_gwWan->text().trimmed()});
        if (!m_gwLan->text().trimmed().isEmpty())  runGatewayCmd({"set","LAN_IF",  m_gwLan->text().trimmed()});
        if (!m_gwCidr->text().trimmed().isEmpty()) runGatewayCmd({"set","LAN_CIDR",m_gwCidr->text().trimmed()});
        QMessageBox::information(this, "Gateway", "Saved. Click \"Enable / apply\" to bring the gateway up with the new settings.");
        refreshGateway();
    });
    g->addWidget(saveBtn, 3, 1);
    lay->addWidget(cfg);

    // ── action buttons ──
    auto* btns = new QWidget;
    auto* bl = new QHBoxLayout(btns);
    bl->setContentsMargins(0,0,0,0);
    auto* onBtn  = new QPushButton("Enable / apply");
    onBtn->setStyleSheet("QPushButton{background:#27ae60;color:#fff;font-weight:bold;padding:5px 12px;border-radius:3px;}");
    auto* offBtn = new QPushButton("Disable");
    offBtn->setStyleSheet("QPushButton{background:#c0392b;color:#fff;font-weight:bold;padding:5px 12px;border-radius:3px;}");
    auto* httpsOn  = new QPushButton("HTTPS inspect ON");
    auto* httpsOff = new QPushButton("HTTPS inspect OFF");
    auto* caBtn    = new QPushButton("Show CA cert…");
    auto* refrBtn  = new QPushButton("Refresh");
    bl->addWidget(onBtn); bl->addWidget(offBtn);
    bl->addSpacing(16);
    bl->addWidget(httpsOn); bl->addWidget(httpsOff); bl->addWidget(caBtn);
    bl->addStretch();
    bl->addWidget(refrBtn);
    lay->addWidget(btns);

    connect(onBtn,  &QPushButton::clicked, this, [this]() { runGatewayCmd({"on"});  refreshGateway(); });
    connect(offBtn, &QPushButton::clicked, this, [this]() { runGatewayCmd({"off"}); refreshGateway(); });
    connect(httpsOn, &QPushButton::clicked, this, [this]() {
        const QString out = runGatewayCmd({"https","on"});
        QMessageBox::information(this, "HTTPS interception", out.isEmpty() ? "Done." : out);
        refreshGateway();
    });
    connect(httpsOff, &QPushButton::clicked, this, [this]() { runGatewayCmd({"https","off"}); refreshGateway(); });
    connect(caBtn, &QPushButton::clicked, this, [this]() {
        const QString ca = runGatewayCmd({"ca"});
        QMessageBox box(this);
        box.setWindowTitle("Gateway CA — install on each client device");
        box.setText("HTTPS inspection requires every device on the LAN to trust this CA,\n"
                    "otherwise browsers/apps will show certificate errors.");
        box.setDetailedText(ca);
        box.exec();
    });
    connect(refrBtn, &QPushButton::clicked, this, &SentinelGui::refreshGateway);

    // ── live status ──
    m_gwStatus = new QTextEdit;
    m_gwStatus->setReadOnly(true);
    m_gwStatus->setStyleSheet("font-family:monospace; font-size:11px; background:#1e1e1e; color:#ddd;");
    lay->addWidget(m_gwStatus, 1);

    QTimer::singleShot(300, this, &SentinelGui::refreshGateway);
    return w;
}

void SentinelGui::refreshGateway()
{
    if (!m_gwStatus) return;
    const QString status = runGatewayCmd({"status"});
    const QString config = runGatewayCmd({"config"});
    m_gwStatus->setPlainText("$ sentinel gateway status\n" + status +
                             "\n\n$ sentinel gateway config\n" + config);
    const bool up = status.contains("masquerade") || status.contains("redirect");
    const bool https = status.contains("https-bump : configured");
    if (m_gwBanner) {
        if (up) {
            m_gwBanner->setText(QString("● Gateway ACTIVE — LAN downloads are being scanned%1.")
                                .arg(https ? " (HTTP + HTTPS)" : " (HTTP only)"));
            m_gwBanner->setStyleSheet("color:#2ecc71; font-weight:bold;");
        } else {
            m_gwBanner->setText("○ Gateway inactive — click \"Enable / apply\" to start scanning LAN traffic.");
            m_gwBanner->setStyleSheet("color:#e67e22; font-weight:bold;");
        }
    }
    // Prefill config fields from the on-disk config the first time.
    if (m_gwWan && m_gwWan->text().isEmpty()) {
        for (const QString& line : config.split('\n')) {
            const QString t = line.trimmed();
            if (t.startsWith("WAN_IF="))   m_gwWan->setText(t.mid(7));
            else if (t.startsWith("LAN_IF="))   m_gwLan->setText(t.mid(7));
            else if (t.startsWith("LAN_CIDR=")) m_gwCidr->setText(t.mid(9));
        }
    }
}

QWidget* SentinelGui::buildLogTab()
{
    auto* w = new QWidget;
    auto* lay = new QVBoxLayout(w);
    auto* row = new QWidget;
    auto* rowLay = new QHBoxLayout(row);
    auto* path = new QLabel(m_logPath);
    path->setStyleSheet("color:#777;");
    auto* choose = new QPushButton("Choose log…");
    connect(choose, &QPushButton::clicked, this, [this, path]() {
        chooseLogFile();
        path->setText(m_logPath);
    });
    rowLay->addWidget(new QLabel("Tailing:"));
    rowLay->addWidget(path, 1);
    rowLay->addWidget(choose);
    lay->addWidget(row);

    m_logView = new QPlainTextEdit;
    m_logView->setReadOnly(true);
    m_logView->setStyleSheet("font-family:monospace; font-size:11px; background:#1e1e1e; color:#ddd;");
    m_logView->setMaximumBlockCount(2000);
    lay->addWidget(m_logView, 1);
    return w;
}

// ───────────────────────── actions ─────────────────────────
void SentinelGui::submitFile()
{
    QString path = m_submitPath->text().trimmed();
    if (path.isEmpty()) { m_submitResult->setText("Pick a file first."); return; }
    QFile f(path);
    if (!f.open(QFile::ReadOnly)) { m_submitResult->setText("Cannot read: " + path); return; }
    QByteArray bytes = f.readAll(); f.close();

    QJsonObject body{
        {"content_b64", QString::fromUtf8(bytes.toBase64())},
        {"filename", QFileInfo(path).fileName()},
        {"source", "GUI"},
        {"timeout_ms", 110000}
    };
    m_submitResult->setText("Submitting… (full pipeline may take a while)");
    post("/api/v1/inline/submit", QJsonDocument(body).toJson(), [this](QNetworkReply* r) {
        QByteArray b = r->readAll();
        if (r->error() != QNetworkReply::NoError) {
            m_submitResult->setText("Error: " + r->errorString() + "\n" + QString::fromUtf8(b));
            return;
        }
        QJsonDocument d = QJsonDocument::fromJson(b);
        m_submitResult->setText(QString::fromUtf8(d.toJson(QJsonDocument::Indented)));
    });
}

void SentinelGui::sendAiCommand()
{
    QString c = m_aiCmd->text().trimmed();
    if (c.isEmpty()) return;
    QJsonObject body{{"command", c}};
    m_aiResponse->setText("Sending…");
    post("/api/v1/ai/command", QJsonDocument(body).toJson(), [this](QNetworkReply* r) {
        QByteArray b = r->readAll();
        if (r->error() != QNetworkReply::NoError) {
            m_aiResponse->setText("Error: " + r->errorString() + "\n" + QString::fromUtf8(b));
            return;
        }
        m_aiResponse->setText(QString::fromUtf8(b));
    });
}

void SentinelGui::saveAnthropicKey()
{
    const QString key = m_anthropicKeyEdit->text().trimmed();
    if (key.isEmpty()) {
        if (m_aiKeyStatus) m_aiKeyStatus->setText("Enter a key (sk-ant-…) first, or use Clear to disable.");
        return;
    }
    if (m_aiKeyStatus) m_aiKeyStatus->setText("Saving…");
    QJsonObject body{{"api_key", key}, {"persist", true}};
    post("/api/v1/ai/key", QJsonDocument(body).toJson(), [this](QNetworkReply* r){
        onAiKeyReply(r);
        // Don't leave the secret sitting in the field once it's stored.
        if (r->error() == QNetworkReply::NoError) m_anthropicKeyEdit->clear();
    });
}

void SentinelGui::onAiKeyReply(QNetworkReply* r)
{
    if (!m_aiKeyStatus) return;
    bool ok = false;
    QJsonDocument doc = readJson(r, &ok);
    if (!ok) { m_aiKeyStatus->setText("AI key: status unavailable (firewall offline?)"); return; }
    const QJsonObject o = doc.object();
    if (o.contains("error")) {
        m_aiKeyStatus->setText("⚠ " + o.value("error").toString());
        m_aiKeyStatus->setStyleSheet("color:#e67e22;");
        return;
    }
    const bool configured = o.value("configured").toBool();
    const QString masked  = o.value("masked").toString();
    const QString source  = o.value("source").toString();
    const bool editable   = o.value("editable").toBool(true);
    if (configured) {
        m_aiKeyStatus->setText(QString("✓ Claude arbiter ENABLED — key %1 (source: %2)")
                                   .arg(masked, source));
        m_aiKeyStatus->setStyleSheet("color:#2ecc71;");
    } else {
        m_aiKeyStatus->setText("✗ No Claude key set — AI arbiter is OFF "
                               "(detection still runs without it).");
        m_aiKeyStatus->setStyleSheet("color:#e74c3c;");
    }
    // If an env var is forcing the key, the GUI can't override it — make that clear.
    if (!editable) {
        m_anthropicKeyEdit->setEnabled(false);
        m_anthropicKeyEdit->setPlaceholderText("set via ANTHROPIC_API_KEY env var — not editable here");
    }
}

void SentinelGui::fixAllVulns()
{
    if (m_vulnFixStatus) {
        m_vulnFixStatus->setText("Dispatching hardening + CVE remediation…");
        m_vulnFixStatus->setStyleSheet("color:#e67e22;");
    }
    post("/api/v1/vulnerabilities/remediate", QByteArray("{}"), [this](QNetworkReply* r) {
        if (!m_vulnFixStatus) return;
        QByteArray b = r->readAll();
        if (r->error() != QNetworkReply::NoError) {
            m_vulnFixStatus->setText("Failed: " + r->errorString());
            m_vulnFixStatus->setStyleSheet("color:#e74c3c;");
            return;
        }
        const QJsonObject o = QJsonDocument::fromJson(b).object();
        const QJsonObject rep = o.value("last_report").toObject();
        QString prev;
        if (!rep.isEmpty() && rep.contains("hardened_params"))
            prev = QString(" (last run: %1 params, %2 CVEs reviewed)")
                       .arg(rep.value("hardened_params").toInt())
                       .arg(rep.value("cves_reviewed").toInt());
        m_vulnFixStatus->setText("✓ Started — CIS hardening + CVE remediation running on the host. "
                                 "Watch the AI/Log tab for applied changes." + prev);
        m_vulnFixStatus->setStyleSheet("color:#2ecc71;");
    });
}

void SentinelGui::addRule()
{
    QJsonObject body{
        {"action", m_ruleAction->text().trimmed()},
        {"protocol", m_ruleProto->text().trimmed()},
        {"source", m_ruleSrc->text().trimmed()},
        {"destination", m_ruleDst->text().trimmed()},
        {"port", m_rulePort->text().trimmed()}
    };
    post("/api/v1/rules", QJsonDocument(body).toJson(), [this](QNetworkReply* r) {
        if (r->error() == QNetworkReply::NoError)
            get("/api/v1/rules", [this](QNetworkReply* rr){ onRulesReply(rr); });
        else
            statusBar()->showMessage("Add rule failed: " + r->errorString(), 4000);
    });
}

void SentinelGui::reloadLogTail()
{
    QFile f(m_logPath);
    if (!f.open(QFile::ReadOnly)) return;
    // Read only the tail to stay light.
    const qint64 maxBytes = 64 * 1024;
    if (f.size() > maxBytes) f.seek(f.size() - maxBytes);
    QByteArray tail = f.readAll();
    f.close();
    int prevScroll = m_logView->verticalScrollBar() ? m_logView->verticalScrollBar()->value() : 0;
    bool atBottom = true;
    if (m_logView->verticalScrollBar())
        atBottom = (prevScroll >= m_logView->verticalScrollBar()->maximum() - 4);
    m_logView->setPlainText(QString::fromUtf8(tail));
    if (atBottom && m_logView->verticalScrollBar())
        m_logView->verticalScrollBar()->setValue(m_logView->verticalScrollBar()->maximum());
}

void SentinelGui::chooseLogFile()
{
    QString f = QFileDialog::getOpenFileName(this, "Choose log file", "/var/log/sentinel");
    if (!f.isEmpty()) { m_logPath = f; reloadLogTail(); }
}

void SentinelGui::editConnection() {}

// ───────────────────────── main ─────────────────────────
int main(int argc, char** argv)
{
    QApplication app(argc, argv);
    app.setApplicationName("SentinelFirewall Control Panel");
    SentinelGui gui;
    // On the appliance the GUI is the ONLY X client (no desktop/WM), launched via
    // `startx`. Without a window manager nothing maximizes it, so go fullscreen
    // when asked (the `gui` console command sets SENTINEL_GUI_FULLSCREEN=1).
    if (qEnvironmentVariableIntValue("SENTINEL_GUI_FULLSCREEN") == 1)
        gui.showFullScreen();
    else
        gui.show();
    return app.exec();
}
