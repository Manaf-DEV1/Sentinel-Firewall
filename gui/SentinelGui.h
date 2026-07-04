#pragma once
//
// SentinelGui — native Qt 6 desktop control panel for SentinelFirewall.
//
// A standalone desktop application (its own window, NOT a browser) that
// monitors and controls a running SentinelFirewall instance entirely through
// its existing REST API. Every panel maps to a real endpoint:
//   GET  /api/v1/health          → connection status
//   GET  /api/v1/status          → live engine statistics
//   GET  /api/v1/inline/stats    → detection counts
//   GET  /api/v1/rules           → firewall rules
//   POST /api/v1/rules           → add a rule
//   GET  /api/v1/vulnerabilities → CVE feed
//   GET  /api/v1/ai/status       → AI orchestrator status
//   POST /api/v1/ai/command      → send an AI command
//   POST /api/v1/inline/submit   → submit a file for analysis
//
// It does NOT invent data — if an endpoint returns nothing, the panel shows
// "no data", never a fabricated value.
//
#include <QMainWindow>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QSslConfiguration>
#include <QSslSocket>
#include <QTimer>
#include <QJsonObject>
#include <QJsonArray>

class QLabel;
class QTextEdit;
class QTableWidget;
class QLineEdit;
class QPushButton;
class QPlainTextEdit;
class QTabWidget;
class QCheckBox;
class QComboBox;

class SentinelGui : public QMainWindow {
    Q_OBJECT
public:
    explicit SentinelGui(QWidget* parent = nullptr);

private slots:
    void refreshAll();
    void onHealthReply(QNetworkReply*);
    void onStatusReply(QNetworkReply*);
    void onInlineStatsReply(QNetworkReply*);
    void onRulesReply(QNetworkReply*);
    void onVulnReply(QNetworkReply*);
    void onAiStatusReply(QNetworkReply*);
    void onEnginesReply(QNetworkReply*);
    void onDownloadsReply(QNetworkReply*);
    void onGeoReply(QNetworkReply*);
    void onDnsReply(QNetworkReply*);
    void onHoneypotReply(QNetworkReply*);
    void onReconReply(QNetworkReply*);
    void onDevicesReply(QNetworkReply*);
    void toggleEngine(const QString& name, bool enabled);
    void releaseDownload(const QString& id);
    void deleteDownload(const QString& id);
    void geoAction(const QString& action, const QString& country);
    void dnsAction(const QString& action, const QString& domain);
    void submitFile();
    void sendAiCommand();
    void saveAnthropicKey();
    void onAiKeyReply(QNetworkReply*);
    void fixAllVulns();
    void addRule();
    void reloadLogTail();
    void chooseLogFile();
    void editConnection();
    void refreshGateway();
    void refreshSiem();
    void refreshFleet();

private:
    // UI builders
    QWidget* buildOverviewTab();
    QWidget* buildDetectionTab();
    QWidget* buildRulesTab();
    QWidget* buildVulnTab();
    QWidget* buildAiTab();
    QWidget* buildSubmitTab();
    QWidget* buildEnginesTab();
    QWidget* buildDownloadsTab();
    QWidget* buildGeoTab();
    QWidget* buildDnsTab();
    QWidget* buildHoneypotTab();
    QWidget* buildReconTab();
    QWidget* buildDevicesTab();
    QWidget* buildGatewayTab();
    QWidget* buildSiemTab();
    QWidget* buildFleetTab();
    QWidget* buildLogTab();

    // Run `sudo -n sentinel gateway <args>` on the local appliance and return its
    // combined output. The gateway (squid + nft) is host-local, so it's driven via
    // the sudoers-allowed console helper rather than the REST API.
    QString runGatewayCmd(const QStringList& args);

    // Networking
    QNetworkRequest makeRequest(const QString& path) const;
    void get(const QString& path, std::function<void(QNetworkReply*)> cb);
    void post(const QString& path, const QByteArray& body, std::function<void(QNetworkReply*)> cb);
    void setConnected(bool ok, const QString& detail = QString());

    QString          m_base = "https://127.0.0.1:8443";
    QString          m_apiKey;
    QString          m_logPath = "/var/log/sentinel/sentinel.log";
    QNetworkAccessManager* m_nam = nullptr;
    QTimer*          m_refreshTimer = nullptr;

    // Header / connection
    QLabel*          m_connDot = nullptr;
    QLabel*          m_connText = nullptr;
    QLineEdit*       m_baseEdit = nullptr;
    QLineEdit*       m_keyEdit = nullptr;

    // Overview KPIs
    QLabel*          m_kpiUptime = nullptr;
    QLabel*          m_kpiBlocked = nullptr;
    QLabel*          m_kpiPackets = nullptr;
    QLabel*          m_kpiRules = nullptr;
    QLabel*          m_kpiAlerts = nullptr;
    QLabel*          m_kpiIface = nullptr;
    QTextEdit*       m_statusJson = nullptr;

    // Detection
    QLabel*          m_detBlocked = nullptr;
    QLabel*          m_detAllowed = nullptr;
    QLabel*          m_detTotal = nullptr;
    QTextEdit*       m_inlineJson = nullptr;

    // Rules
    QTableWidget*    m_rulesTable = nullptr;
    QLineEdit*       m_ruleAction = nullptr;
    QLineEdit*       m_ruleProto = nullptr;
    QLineEdit*       m_ruleSrc = nullptr;
    QLineEdit*       m_ruleDst = nullptr;
    QLineEdit*       m_rulePort = nullptr;

    // Vulnerabilities
    QTableWidget*    m_vulnTable = nullptr;
    QLabel*          m_vulnFixStatus = nullptr;

    // AI
    QTextEdit*       m_aiStatus = nullptr;
    QLineEdit*       m_aiCmd = nullptr;
    QTextEdit*       m_aiResponse = nullptr;
    QLabel*          m_aiKeyStatus = nullptr;     // masked key status / source
    QLineEdit*       m_anthropicKeyEdit = nullptr; // password-style key entry

    // Submit
    QLineEdit*       m_submitPath = nullptr;
    QTextEdit*       m_submitResult = nullptr;

    // Engines
    QTableWidget*    m_enginesTable = nullptr;

    // Downloads / quarantine
    QTableWidget*    m_downloadsTable = nullptr;

    // GeoBlocker
    QLabel*          m_geoInfo = nullptr;
    QLineEdit*       m_geoCountry = nullptr;
    QTableWidget*    m_geoTable = nullptr;

    // DNS firewall
    QLineEdit*       m_dnsDomain = nullptr;
    QLabel*          m_dnsInfo = nullptr;
    QTableWidget*    m_dnsTable = nullptr;

    // Honeypot
    QLabel*          m_honeypotInfo = nullptr;
    QTableWidget*    m_honeypotTable = nullptr;
    QLabel*          m_reconInfo = nullptr;
    QTableWidget*    m_reconTable = nullptr;
    QLabel*          m_devicesInfo = nullptr;
    QTableWidget*    m_devicesTable = nullptr;

    // Gateway (transparent inline scanning) — drives `sentinel gateway`.
    QTextEdit*       m_gwStatus = nullptr;
    QLineEdit*       m_gwWan = nullptr;
    QLineEdit*       m_gwLan = nullptr;
    QLineEdit*       m_gwCidr = nullptr;
    QLabel*          m_gwBanner = nullptr;

    // SIEM
    QLabel*          m_siemStats = nullptr;
    QTableWidget*    m_siemTable = nullptr;
    QLineEdit*       m_siemName  = nullptr;
    QComboBox*       m_siemProto = nullptr;
    QLineEdit*       m_siemHost  = nullptr;
    QLineEdit*       m_siemPort  = nullptr;
    QLineEdit*       m_siemKey   = nullptr;
    QLineEdit*       m_siemIndex = nullptr;

    // Fleet (central management)
    QTextEdit*       m_fleetStatus = nullptr;
    QLineEdit*       m_fleetUrl    = nullptr;
    QLineEdit*       m_fleetToken  = nullptr;
    QCheckBox*       m_fleetVerify = nullptr;
    QCheckBox*       m_fleetApply  = nullptr;

    // Log
    QPlainTextEdit*  m_logView = nullptr;
};
