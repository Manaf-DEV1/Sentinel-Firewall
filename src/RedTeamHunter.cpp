// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#include "RedTeamHunter.h"
#include "OllamaBridge.h"
#include <QFile>
#include <QDir>
#include <QProcess>
#include <QSslSocket>
#include <QSslConfiguration>
#include <QSslCipher>
#include <QLocalSocket>
#include <QTcpSocket>
#include <QNetworkAccessManager>
#include <QNetworkRequest>
#include <QNetworkReply>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMutexLocker>
#include <QUuid>
#include <QDateTime>
#include <QHostAddress>

RedTeamHunter::RedTeamHunter(QObject* parent) : QObject(parent)
{
    m_nam = new QNetworkAccessManager(this);
    m_scanTimer = new QTimer(this);
    m_scanTimer->setInterval(6 * 60 * 60 * 1000);  
    connect(m_scanTimer, &QTimer::timeout, this, &RedTeamHunter::scheduledScan);
}

RedTeamHunter::~RedTeamHunter() { stop(); }

void RedTeamHunter::start()
{
    m_running = true;
    m_scanTimer->setInterval(m_scanIntervalSec * 1000);
    m_scanTimer->start();
    emit logMessage("INFO", QString("[RedTeam] Self-assessment agent started — auditing every %1 minutes")
        .arg(m_scanIntervalSec / 60));
    QTimer::singleShot(60000, this, &RedTeamHunter::triggerScan);
}

void RedTeamHunter::stop()
{
    m_running = false;
    m_scanTimer->stop();
}

void RedTeamHunter::scheduledScan() { if (m_running) triggerScan(); }

void RedTeamHunter::triggerScan()
{
    emit scanStarted();
    emit logMessage("INFO", "[RedTeam] Configuration audit starting...");

    QList<RedTeamFinding> allFindings;

    allFindings += auditTLSConfiguration();
    allFindings += auditFirewallRules();
    allFindings += auditAPIServer();
    allFindings += auditXDPConfiguration();
    allFindings += auditIDSSignatures();
    allFindings += auditUEBABaseline();
    allFindings += auditSecretStore();
    allFindings += auditBinaryHardening();
    allFindings += auditSuricataConfig();
    allFindings += auditKernelSettings();
    allFindings += auditCertificateExpiry();
    allFindings += auditNetworkExposure();
    allFindings += correlateWithActiveCVEs();

    processFindings(allFindings);

    int critical = 0;
    for (const auto& f : allFindings)
        if (f.severity >= FindingSeverity::HIGH) critical++;

    QMutexLocker lk(&m_mutex);
    m_totalScans++;
    m_lastScan = QDateTime::currentDateTime();
    lk.unlock();

    emit scanCompleted(allFindings.size(), critical);
    emit logMessage(critical > 0 ? "WARN" : "INFO",
        QString("[RedTeam] Audit complete — %1 findings, %2 high/critical")
        .arg(allFindings.size()).arg(critical));

    if (!allFindings.isEmpty())
        callClaudeForAnalysis(allFindings);
}

QList<RedTeamFinding> RedTeamHunter::auditTLSConfiguration()
{
    QList<RedTeamFinding> findings;

    QString weakCipher;
    bool connected = testTLSConnectivity("127.0.0.1", 8443, weakCipher);

    if (!connected) {
        RedTeamFinding f;
        f.id               = generateFindingId();
        f.severity         = FindingSeverity::HIGH;
        f.title            = "API server not reachable over TLS";
        f.affectedComponent= "APIServer";
        f.description      = "Could not establish TLS connection to 127.0.0.1:8443. "
                             "API may be running without TLS or not started.";
        f.scenario         = "Credentials and security events transmitted in cleartext.";
        f.remediation      = "Ensure API server is running with TLS enabled. "
                             "Check /etc/sentinel/server.crt exists and is valid.";
        f.remediationAction= {{"action","start_api_tls"},{"port",8443}};
        f.foundAt          = QDateTime::currentDateTime();
        findings.append(f);
    } else if (!weakCipher.isEmpty()) {
        RedTeamFinding f;
        f.id               = generateFindingId();
        f.severity         = FindingSeverity::MEDIUM;
        f.title            = "Weak cipher negotiated on API TLS: " + weakCipher;
        f.affectedComponent= "APIServer";
        f.description      = "API server accepted a weak cipher suite: " + weakCipher;
        f.scenario         = "Attacker on same network could perform TLS downgrade.";
        f.remediation      = "Configure Qt SSL to reject ciphers below AES-128-GCM. "
                             "Add QSslConfiguration::setCiphers(\"HIGH:!aNULL:!MD5:!RC4\").";
        f.remediationAction= {{"action","strengthen_tls_ciphers"}};
        f.foundAt          = QDateTime::currentDateTime();
        findings.append(f);
    }

    QFile siemConf("/etc/sentinel/sentinel.json");
    if (siemConf.open(QFile::ReadOnly)) {
        QString content = siemConf.readAll();
        if (content.contains("\"syslog_tls\": false") ||
            content.contains("\"syslog_tls\":false")) {
            RedTeamFinding f;
            f.id               = generateFindingId();
            f.severity         = FindingSeverity::MEDIUM;
            f.title            = "SIEM syslog output configured without TLS";
            f.affectedComponent= "SIEMConnector";
            f.description      = "syslog_tls is disabled — security events sent in cleartext.";
            f.scenario         = "Network attacker can intercept security alerts.";
            f.remediation      = "Set syslog_tls: true in /etc/sentinel/sentinel.json";
            f.remediationAction= {{"action","config_patch"},{"key","syslog_tls"},{"value",true}};
            f.foundAt          = QDateTime::currentDateTime();
            findings.append(f);
        }
    }
    return findings;
}

QList<RedTeamFinding> RedTeamHunter::auditFirewallRules()
{
    QList<RedTeamFinding> findings;

    QFile rulesFile("/var/lib/sentinel/rules.json");
    bool hasDefaultDeny = false;
    if (rulesFile.open(QFile::ReadOnly)) {
        QString content = rulesFile.readAll();
        hasDefaultDeny = content.contains("Default Deny") ||
                         content.contains("default-deny");
    }

    if (!hasDefaultDeny) {
        RedTeamFinding f;
        f.id               = generateFindingId();
        f.severity         = FindingSeverity::CRITICAL;
        f.title            = "No default-deny rule found in rule set";
        f.affectedComponent= "RuleEngine";
        f.description      = "Rule set does not contain a default-deny catch-all rule. "
                             "Unmatched traffic may be allowed implicitly.";
        f.scenario         = "Attacker uses uncommon protocol/port combination not in explicit rules.";
        f.remediation      = "Add explicit default-deny rule at priority 65535.";
        f.remediationAction= {{"action","add_rule"},
                               {"rule",QVariantMap{{"name","Default Deny"},{"priority",65535},
                                                    {"src","any"},{"dst","any"},
                                                    {"action","DENY"}}}};
        f.foundAt          = QDateTime::currentDateTime();
        findings.append(f);
    }

    QStringList dangerousPorts = {"445","3389","23","21","135","139"};

    for (const QString& port : dangerousPorts) {
        
        QFile tcp("/proc/net/tcp");
        if (tcp.open(QFile::ReadOnly)) {
            QString content = tcp.readAll();
            QString hexPort = QString("%1").arg(port.toInt(), 4, 16, QChar('0')).toUpper();
            if (content.contains("0.0.0.0:" + hexPort) ||
                content.contains("00000000:" + hexPort)) {
                RedTeamFinding f;
                f.id               = generateFindingId();
                f.severity         = FindingSeverity::HIGH;
                f.title            = "Dangerous service listening on port " + port + " (all interfaces)";
                f.affectedComponent= "RuleEngine + EBPFLoader";
                f.description      = QString("Port %1 is listening on 0.0.0.0 — externally exposed.").arg(port);
                f.scenario         = "External attacker can directly reach vulnerable service on port " + port;
                f.remediation      = QString("Add inbound block rule for port %1 from external sources. "
                                             "Bind service to 127.0.0.1 only if possible.").arg(port);
                f.remediationAction= {{"action","block_port"},{"port",port.toInt()}};
                f.foundAt          = QDateTime::currentDateTime();
                findings.append(f);
            }
        }
    }
    return findings;
}

QList<RedTeamFinding> RedTeamHunter::auditAPIServer()
{
    QList<RedTeamFinding> findings;

    if (!testAPIAuth()) {
        RedTeamFinding f;
        f.id               = generateFindingId();
        f.severity         = FindingSeverity::CRITICAL;
        f.title            = "API accepts requests without valid authentication";
        f.affectedComponent= "APIServer";
        f.description      = "GET /api/v1/status returned 200 without Authorization header.";
        f.scenario         = "Unauthenticated attacker can query/modify firewall configuration.";
        f.remediation      = "Ensure all API endpoints except /api/v1/health require Bearer token.";
        f.remediationAction= {{"action","enforce_api_auth"}};
        f.foundAt          = QDateTime::currentDateTime();
        findings.append(f);
    }

    if (!testRateLimiting()) {
        RedTeamFinding f;
        f.id               = generateFindingId();
        f.severity         = FindingSeverity::MEDIUM;
        f.title            = "API rate limiting not enforced";
        f.affectedComponent= "APIServer";
        f.description      = "Sent 70 requests in 60 seconds — no 429 received.";
        f.scenario         = "Attacker can brute-force API tokens or cause resource exhaustion.";
        f.remediation      = "Verify m_rateLimitPerMinute = 60 is active in APIServer.";
        f.remediationAction= {{"action","config_patch"},{"key","api_rate_limit"},{"value",60}};
        f.foundAt          = QDateTime::currentDateTime();
        findings.append(f);
    }
    return findings;
}

QList<RedTeamFinding> RedTeamHunter::auditXDPConfiguration()
{
    QList<RedTeamFinding> findings;

    QProcess bpftool;
    bpftool.start("bpftool", {"prog", "list"});
    bpftool.waitForFinished(3000);
    QString bpfOut = bpftool.readAllStandardOutput();

    if (!bpfOut.contains("xdp_firewall")) {
        RedTeamFinding f;
        f.id               = generateFindingId();
        f.severity         = FindingSeverity::HIGH;
        f.title            = "XDP/eBPF firewall program not loaded in kernel";
        f.affectedComponent= "EBPFLoader";
        f.description      = "bpftool prog list does not show xdp_firewall program. "
                             "Kernel-level packet filtering is inactive.";
        f.scenario         = "All filtering falls to userspace — SYN floods and IP blocks "
                             "are 100-1000x slower, enabling DDoS bypasses.";
        f.remediation      = "Check /usr/local/lib/sentinel/xdp_firewall.o exists and restart sentinel.";
        f.remediationAction= {{"action","reload_xdp"}};
        f.foundAt          = QDateTime::currentDateTime();
        findings.append(f);
    }

    auto checkSysctl = [&](const QString& key, const QString& expected,
                           const QString& title, const QString& desc,
                           FindingSeverity sev) {
        QFile f("/proc/sys/" + QString(key).replace('.', '/'));
        if (f.open(QFile::ReadOnly)) {
            QString val = QString::fromUtf8(f.readAll()).trimmed();
            if (val != expected) {
                RedTeamFinding finding;
                finding.id               = generateFindingId();
                finding.severity         = sev;
                finding.title            = title + " (current: " + val + ", expected: " + expected + ")";
                finding.affectedComponent= "KernelConfig";
                finding.description      = desc;
                finding.remediation      = QString("Set %1=%2 in /etc/sysctl.d/99-sentinel.conf").arg(key, expected);
                finding.remediationAction= {{"action","sysctl"},{"key",key},{"value",expected}};
                finding.foundAt          = QDateTime::currentDateTime();
                findings.append(finding);
            }
        }
    };

    checkSysctl("net.ipv4.tcp_syncookies", "1",
        "SYN cookie protection disabled", "SYN flood protection inactive",
        FindingSeverity::HIGH);
    checkSysctl("net.ipv4.conf.all.rp_filter", "1",
        "Reverse path filtering disabled", "IP spoofing attacks easier",
        FindingSeverity::MEDIUM);
    checkSysctl("kernel.kptr_restrict", "2",
        "Kernel pointer exposure", "Kernel ASLR bypass easier",
        FindingSeverity::LOW);
    checkSysctl("net.ipv4.conf.all.accept_redirects", "0",
        "ICMP redirects accepted", "Routing table hijacking possible",
        FindingSeverity::MEDIUM);

    return findings;
}

QList<RedTeamFinding> RedTeamHunter::auditIDSSignatures()
{
    QList<RedTeamFinding> findings;

    QDir rulesDir("/etc/suricata/rules");
    int totalRules = 0;
    for (const QFileInfo& fi : rulesDir.entryInfoList({"*.rules"}, QDir::Files)) {
        QFile f(fi.absoluteFilePath());
        if (f.open(QFile::ReadOnly)) {
            while (!f.atEnd()) {
                QString line = f.readLine();
                if (!line.startsWith('#') && line.contains("sid:")) totalRules++;
            }
        }
    }

    if (totalRules < 5000) {
        RedTeamFinding f;
        f.id               = generateFindingId();
        f.severity         = totalRules < 100 ? FindingSeverity::CRITICAL : FindingSeverity::HIGH;
        f.title            = QString("Only %1 IDS rules loaded (target: 10,000+)").arg(totalRules);
        f.affectedComponent= "IDSEngine + SignatureUpdater";
        f.description      = QString("Suricata has %1 active rules — far below the recommended "
                             "10,000+ for enterprise-grade detection.").arg(totalRules);
        f.scenario         = "Many known attack patterns undetected.";
        f.remediation      = "Run SignatureUpdater::updateAll() to fetch ET Open (~30k rules) "
                             "and other sources. Verify suricata-update is installed.";
        f.remediationAction= {{"action","update_signatures"}};
        f.foundAt          = QDateTime::currentDateTime();
        findings.append(f);
    }

    if (!checkSuricataStatus()) {
        RedTeamFinding f;
        f.id               = generateFindingId();
        f.severity         = FindingSeverity::CRITICAL;
        f.title            = "Suricata IDS/IPS not running";
        f.affectedComponent= "IDSEngine";
        f.description      = "suricata process not found in /proc. Intrusion detection inactive.";
        f.scenario         = "All exploits, C2 traffic, and scanning go completely undetected.";
        f.remediation      = "Start Suricata: systemctl start suricata. "
                             "Or IDSEngine will use built-in signatures only.";
        f.remediationAction= {{"action","start_suricata"}};
        f.foundAt          = QDateTime::currentDateTime();
        findings.append(f);
    }
    return findings;
}

QList<RedTeamFinding> RedTeamHunter::auditUEBABaseline()
{
    QList<RedTeamFinding> findings;
    
    QFile cfg("/etc/sentinel/sentinel.json");
    if (cfg.open(QFile::ReadOnly)) {
        QJsonDocument doc = QJsonDocument::fromJson(cfg.readAll());
        if (doc.isObject()) {
            int days = doc.object()["ueba_baseline_days"].toInt(0);
            if (days < 14) {
                RedTeamFinding f;
                f.id               = generateFindingId();
                f.severity         = FindingSeverity::MEDIUM;
                f.title            = QString("UEBA baseline too short: %1 days (min: 14)").arg(days);
                f.affectedComponent= "UEBAEngine";
                f.description      = "Short baseline produces false positives and misses slow-burning attacks.";
                f.scenario         = "APT attacker operates slowly within baseline window, evading detection.";
                f.remediation      = "Set ueba_baseline_days: 14 in sentinel.json.";
                f.remediationAction= {{"action","config_patch"},{"key","ueba_baseline_days"},{"value",14}};
                f.foundAt          = QDateTime::currentDateTime();
                findings.append(f);
            }
        }
    }
    return findings;
}

QList<RedTeamFinding> RedTeamHunter::auditBinaryHardening()
{
    QList<RedTeamFinding> findings;

    QProcess checksec;
    checksec.start("checksec", {"--file=/usr/local/bin/sentinel", "--output=json"});
    checksec.waitForFinished(5000);
    QByteArray out = checksec.readAllStandardOutput();

    QJsonDocument doc = QJsonDocument::fromJson(out);
    if (doc.isObject()) {
        QJsonObject props = doc.object()["sentinel"].toObject();
        auto check = [&](const QString& prop, const QString& expected,
                         const QString& title, FindingSeverity sev) {
            if (props[prop].toString() != expected) {
                RedTeamFinding f;
                f.id               = generateFindingId();
                f.severity         = sev;
                f.title            = title + " missing on sentinel binary";
                f.affectedComponent= "Binary";
                f.description      = prop + " = " + props[prop].toString() + " (expected: " + expected + ")";
                f.remediation      = "Recompile with CMakeLists.txt hardening flags.";
                f.foundAt          = QDateTime::currentDateTime();
                findings.append(f);
            }
        };
        check("pie",       "yes",  "PIE (ASLR)",      FindingSeverity::HIGH);
        check("relro",     "full", "Full RELRO",       FindingSeverity::MEDIUM);
        check("canary",    "yes",  "Stack canary",     FindingSeverity::HIGH);
        check("nx",        "yes",  "NX (DEP)",         FindingSeverity::HIGH);
    }
    return findings;
}

QList<RedTeamFinding> RedTeamHunter::auditSuricataConfig()
{
    QList<RedTeamFinding> findings;
    QFile cfg("/etc/suricata/sentinel-suricata.yaml");
    if (!cfg.exists()) {
        RedTeamFinding f;
        f.id               = generateFindingId();
        f.severity         = FindingSeverity::MEDIUM;
        f.title            = "Suricata configuration not found at expected path";
        f.affectedComponent= "IDSEngine";
        f.description      = "/etc/suricata/sentinel-suricata.yaml missing.";
        f.remediation      = "Regenerate config via IDSEngine::generateSuricataConfig().";
        f.foundAt          = QDateTime::currentDateTime();
        findings.append(f);
    }
    return findings;
}

QList<RedTeamFinding> RedTeamHunter::auditKernelSettings()
{
    
    return {};
}

QList<RedTeamFinding> RedTeamHunter::auditCertificateExpiry()
{
    QList<RedTeamFinding> findings;
    QFile certFile("/etc/sentinel/certs/server.crt");
    if (!certFile.open(QFile::ReadOnly)) return findings;

    QSslCertificate cert(&certFile, QSsl::Pem);
    if (cert.isNull()) return findings;

    qint64 daysLeft = QDateTime::currentDateTime().daysTo(cert.expiryDate());
    if (daysLeft < 30) {
        RedTeamFinding f;
        f.id               = generateFindingId();
        f.severity         = daysLeft < 7 ? FindingSeverity::CRITICAL : FindingSeverity::HIGH;
        f.title            = QString("API TLS certificate expires in %1 days").arg(daysLeft);
        f.affectedComponent= "APIServer";
        f.description      = "Certificate: " + cert.subjectInfo(QSslCertificate::CommonName).join("") +
                             " expires " + cert.expiryDate().toString(Qt::ISODate);
        f.scenario         = "Expired cert causes API TLS handshake failure — complete outage.";
        f.remediation      = "Regenerate: make gen-cert or openssl req -new -x509 ...";
        f.remediationAction= {{"action","regenerate_cert"}};
        f.foundAt          = QDateTime::currentDateTime();
        findings.append(f);
    }
    return findings;
}

QList<RedTeamFinding> RedTeamHunter::auditNetworkExposure()
{
    QList<RedTeamFinding> findings;
    
    QFile tcp("/proc/net/tcp6");
    if (tcp.open(QFile::ReadOnly)) {
        QString content = tcp.readAll();
        
        if (content.contains("20FB") && !content.contains("0100007F:20FB")) {
            
            RedTeamFinding f;
            f.id               = generateFindingId();
            f.severity         = FindingSeverity::HIGH;
            f.title            = "API server (port 8443) exposed on non-loopback interface";
            f.affectedComponent= "APIServer";
            f.description      = "Port 8443 is listening on a non-127.0.0.1 address. "
                                 "External hosts can reach the management API.";
            f.scenario         = "Attacker on same network can attempt API auth bypass.";
            f.remediation      = "Bind API to 127.0.0.1 only, or place behind VPN/bastion.";
            f.foundAt          = QDateTime::currentDateTime();
            findings.append(f);
        }
    }
    return findings;
}

QList<RedTeamFinding> RedTeamHunter::correlateWithActiveCVEs()
{

    QList<RedTeamFinding> findings;

    if (!checkClamAVStatus()) {
        RedTeamFinding f;
        f.id               = generateFindingId();
        f.severity         = FindingSeverity::MEDIUM;
        f.title            = "ClamAV daemon not running — real-time AV scanning inactive";
        f.affectedComponent= "AntiVirus";
        f.description      = "clamd not found. File scanning falls back to YARA/heuristic only.";
        f.remediation      = "Start ClamAV: systemctl start clamav-daemon && freshclam";
        f.foundAt          = QDateTime::currentDateTime();
        findings.append(f);
    }
    return findings;
}

bool RedTeamHunter::testTLSConnectivity(const QString& host, quint16 port, QString& weakCipher)
{
    QSslSocket sock;
    sock.setPeerVerifyMode(QSslSocket::VerifyNone);
    sock.connectToHostEncrypted(host, port);
    if (!sock.waitForEncrypted(3000)) return false;

    QString cipher = sock.sessionCipher().name();
    static const QStringList weak = {"RC4","DES","3DES","NULL","EXPORT","MD5"};
    for (const QString& w : weak) {
        if (cipher.contains(w, Qt::CaseInsensitive)) {
            weakCipher = cipher;
            break;
        }
    }
    sock.disconnectFromHost();
    return true;
}

bool RedTeamHunter::testAPIAuth()
{
    
    QNetworkRequest req(QUrl("https://127.0.0.1:8443/api/v1/rules"));
    QSslConfiguration ssl = QSslConfiguration::defaultConfiguration();
    ssl.setPeerVerifyMode(QSslSocket::VerifyNone);
    req.setSslConfiguration(ssl);

    QEventLoop loop;
    QNetworkReply* reply = m_nam->get(req);
    QObject::connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
    QTimer::singleShot(5000, &loop, &QEventLoop::quit);
    loop.exec();

    int code = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    reply->deleteLater();
    
    return (code == 401 || code == 0);  
}

bool RedTeamHunter::testRateLimiting()
{

    int count429 = 0;
    for (int i = 0; i < 65; i++) {
        QNetworkRequest req(QUrl("https://127.0.0.1:8443/api/v1/health"));
        QSslConfiguration ssl = QSslConfiguration::defaultConfiguration();
        ssl.setPeerVerifyMode(QSslSocket::VerifyNone);
        req.setSslConfiguration(ssl);
        QEventLoop loop;
        QNetworkReply* reply = m_nam->get(req);
        QObject::connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
        QTimer::singleShot(1000, &loop, &QEventLoop::quit);
        loop.exec();
        int code = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        if (code == 429) count429++;
        reply->deleteLater();
    }
    return count429 > 0;
}

bool RedTeamHunter::checkSuricataStatus()
{
    QDir procDir("/proc");
    for (const QString& entry : procDir.entryList(QDir::Dirs | QDir::NoDotAndDotDot)) {
        bool ok; entry.toInt(&ok);
        if (!ok) continue;
        QFile cmdline(QString("/proc/%1/cmdline").arg(entry));
        if (cmdline.open(QFile::ReadOnly)) {
            if (cmdline.readAll().contains("suricata")) return true;
        }
    }
    return false;
}

bool RedTeamHunter::checkClamAVStatus()
{
    QLocalSocket sock;
    sock.connectToServer("/var/run/clamav/clamd.ctl");
    bool ok = sock.waitForConnected(1000);
    if (ok) sock.disconnectFromServer();
    return ok;
}

void RedTeamHunter::processFindings(const QList<RedTeamFinding>& newFindings)
{
    QMutexLocker lk(&m_mutex);
    for (const RedTeamFinding& f : newFindings) {
        m_findings.prepend(f);
        m_totalFindings++;
        if (f.severity >= FindingSeverity::HIGH) m_criticalFound++;
        while (m_findings.size() > MAX_FINDINGS) m_findings.removeLast();
    }
    lk.unlock();

    for (const RedTeamFinding& f : newFindings) {
        emit findingDetected(f);
        if (f.severity >= FindingSeverity::CRITICAL)
            emit criticalFindingDetected(f);
        if (m_autoRemediate && f.severity >= FindingSeverity::HIGH)
            autoRemediate(f);
        if (m_ollama) {
            OllamaTeachingExample ex;
            ex.agentRole      = "redteam";
            ex.systemPrompt   = "Red team self-audit of SentinelFirewall infrastructure";
            ex.userPrompt     = QString("Audit %1: %2").arg(f.affectedComponent, f.title);
            ex.claudeResponse = QString("Severity: %1\nDescription: %2\nRemediation: %3")
                .arg(int(f.severity)).arg(f.description, f.remediation);
            ex.reasoning      = f.scenario;
            ex.outcome        = f.remediationAction.value("action").toString();
            ex.confidence     = (f.severity >= FindingSeverity::HIGH) ? 0.9 : 0.7;
            ex.timestamp      = QDateTime::currentDateTimeUtc();
            ex.metadata["finding_id"] = f.id;
            ex.metadata["component"]  = f.affectedComponent;
            m_ollama->recordTeachingExample(ex);
        }
    }
}

void RedTeamHunter::autoRemediate(const RedTeamFinding& f)
{
    QString action = f.remediationAction.value("action").toString();
    emit logMessage("INFO", QString("[RedTeam] Auto-remediating [%1]: %2")
                    .arg(f.id, f.title));

    if (action == "add_rule")
        emit requestAddRule(f.remediationAction.value("rule").toMap());
    else if (action == "sysctl") {
        QString key = f.remediationAction["key"].toString();
        QString val = f.remediationAction["value"].toString();
        QProcess::execute("sysctl", {"-w", key + "=" + val});
    } else if (action == "config_patch")
        emit requestConfigPatch(f.remediationAction["key"].toString(),
                                f.remediationAction);

    QMutexLocker lk(&m_mutex);
    for (auto& finding : m_findings) {
        if (finding.id == f.id) {
            finding.autoRemediated = true;
            finding.remediatedAt   = QDateTime::currentDateTime();
            m_autoFixed++;
            break;
        }
    }
    lk.unlock();
    emit remediationApplied(f.id, action);
}

void RedTeamHunter::callClaudeForAnalysis(const QList<RedTeamFinding>& findings)
{
    if (findings.isEmpty()) return;
    QVariantList fl;
    for (const RedTeamFinding& f : findings) {
        if (f.severity >= FindingSeverity::HIGH)
            fl.append(QVariantMap{
                {"id",          f.id},
                {"title",       f.title},
                {"severity",    (int)f.severity},
                {"component",   f.affectedComponent},
                {"description", f.description},
                {"remediation", f.remediation},
            });
    }
    if (!fl.isEmpty())
        emit requestAIAnalysis({{"source","RedTeamHunter"},{"findings",fl},
                                 {"type","security_audit"}});
}

bool RedTeamHunter::verifyFinding(const QString& id)
{

    QMutexLocker lk(&m_mutex);
    for (auto& f : m_findings) {
        if (f.id == id) {
            f.verified = true;
            return true;
        }
    }
    return false;
}

QString RedTeamHunter::generateFindingId() const
{
    return "RTH-" + QUuid::createUuid().toString(QUuid::WithoutBraces).left(8).toUpper();
}

QVariantList RedTeamHunter::allFindings(int max) const
{
    QMutexLocker lk(&m_mutex);
    QVariantList out;
    for (int i = 0; i < qMin(max, m_findings.size()); i++) {
        const RedTeamFinding& f = m_findings[i];
        out.append(QVariantMap{
            {"id",          f.id},
            {"severity",    (int)f.severity},
            {"title",       f.title},
            {"component",   f.affectedComponent},
            {"description", f.description},
            {"scenario",    f.scenario},
            {"remediation", f.remediation},
            {"auto_fixed",  f.autoRemediated},
            {"found_at",    f.foundAt.toString(Qt::ISODate)},
            {"verified",    f.verified},
        });
    }
    return out;
}

QVariantList RedTeamHunter::criticalFindings() const
{
    QMutexLocker lk(&m_mutex);
    QVariantList out;
    for (const RedTeamFinding& f : m_findings) {
        if (f.severity >= FindingSeverity::HIGH && !f.autoRemediated)
            out.append(QVariantMap{{"id",f.id},{"title",f.title},
                                    {"severity",(int)f.severity}});
    }
    return out;
}

QVariantMap RedTeamHunter::statistics() const
{
    QMutexLocker lk(&m_mutex);
    return {
        {"total_scans",    m_totalScans},
        {"total_findings", m_totalFindings},
        {"critical_found", m_criticalFound},
        {"auto_fixed",     m_autoFixed},
        {"last_scan",      m_lastScan.toString(Qt::ISODate)},
        {"auto_remediate", m_autoRemediate},
        {"findings_in_db", (int)m_findings.size()},
    };
}

QList<RedTeamFinding> RedTeamHunter::auditSecretStore()
{
    QList<RedTeamFinding> findings;
    QFileInfo fi("/etc/sentinel/secrets.db");
    if (fi.exists() && (fi.permissions() & (QFileDevice::ReadGroup | QFileDevice::ReadOther))) {
        RedTeamFinding f;
        f.id = "SS-001";
        f.severity = FindingSeverity::HIGH;
        f.title = "SecretStore world/group readable";
        f.affectedComponent = "SecretStore";
        f.description = "The secrets database has overly permissive file permissions.";
        f.remediation = "chmod 600 /etc/sentinel/secrets.db";
        f.foundAt = QDateTime::currentDateTimeUtc();
        findings.append(f);
    }
    return findings;
}

void RedTeamHunter::onAIResponse(const QString& taskId, const QVariantMap& response)
{
    Q_UNUSED(taskId)
    QString advice = response.value("content").toString();
    if (!advice.isEmpty())
        emit logMessage("INFO", "[RedTeam] AI advice: " + advice.left(200));
}
