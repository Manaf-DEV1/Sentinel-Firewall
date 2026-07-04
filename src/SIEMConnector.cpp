// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#include "SIEMConnector.h"
#include <QNetworkRequest>
#include <QNetworkReply>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QUdpSocket>
#include <QSslSocket>
#include <QSslConfiguration>
#include <QMutexLocker>
#include <QDateTime>
#include <QHostAddress>
#include <QFile>
#include <QDir>
#include <QFileInfo>

SIEMConnector::SIEMConnector(QObject* parent) : QObject(parent)
{
    m_nam = new QNetworkAccessManager(this);

    m_flushTimer = new QTimer(this);
    m_flushTimer->setInterval(2000);
    connect(m_flushTimer, &QTimer::timeout, this, &SIEMConnector::processSendQueue);
    m_flushTimer->start();
}

SIEMConnector::~SIEMConnector() { flush(); }

void SIEMConnector::addTarget(const SIEMTarget& t)
{
    QMutexLocker lk(&m_mutex);
    m_targets.append(t);
    emit logMessage("INFO", QString("[SIEM] Target added: %1 → %2:%3 (%4)")
                    .arg(t.name, t.host).arg(t.port)
                    .arg(t.protocol == SIEMProtocol::SYSLOG_TLS ? "Syslog/TLS" :
                         t.protocol == SIEMProtocol::ELASTICSEARCH ? "Elasticsearch" :
                         t.protocol == SIEMProtocol::SPLUNK_HEC ? "Splunk HEC" : "Webhook"));
}

void SIEMConnector::removeTarget(const QString& name)
{
    QMutexLocker lk(&m_mutex);
    m_targets.erase(std::remove_if(m_targets.begin(), m_targets.end(),
        [&](const SIEMTarget& t){ return t.name == name; }), m_targets.end());
}

void SIEMConnector::clearTargets()
{
    QMutexLocker lk(&m_mutex);
    m_targets.clear();
}

QString SIEMConnector::protocolToString(SIEMProtocol p)
{
    switch (p) {
        case SIEMProtocol::SYSLOG_UDP:    return "syslog_udp";
        case SIEMProtocol::SYSLOG_TLS:    return "syslog_tls";
        case SIEMProtocol::ELASTICSEARCH: return "elasticsearch";
        case SIEMProtocol::SPLUNK_HEC:    return "splunk_hec";
        case SIEMProtocol::WEBHOOK_JSON:  return "webhook_json";
    }
    return "syslog_udp";
}

bool SIEMConnector::protocolFromString(const QString& s, SIEMProtocol& out)
{
    const QString k = s.trimmed().toLower();
    if      (k == "syslog_udp")    out = SIEMProtocol::SYSLOG_UDP;
    else if (k == "syslog_tls")    out = SIEMProtocol::SYSLOG_TLS;
    else if (k == "elasticsearch") out = SIEMProtocol::ELASTICSEARCH;
    else if (k == "splunk_hec")    out = SIEMProtocol::SPLUNK_HEC;
    else if (k == "webhook_json")  out = SIEMProtocol::WEBHOOK_JSON;
    else return false;
    return true;
}

void SIEMConnector::setConfigPath(const QString& p) { QMutexLocker lk(&m_mutex); m_configPath = p; }

QVariantList SIEMConnector::targetsInfo() const
{
    QMutexLocker lk(&m_mutex);
    QVariantList out;
    for (const SIEMTarget& t : m_targets) {
        out.append(QVariantMap{
            {"name", t.name}, {"protocol", protocolToString(t.protocol)},
            {"host", t.host}, {"port", t.port}, {"index", t.index},
            {"enabled", t.enabled}, {"tls_verify", t.tlsVerify},
            {"has_key", !t.apiKey.isEmpty()},   // never expose the secret itself
        });
    }
    return out;
}

bool SIEMConnector::addTargetFromMap(const QVariantMap& m, QString* err)
{
    SIEMTarget t;
    t.name = m.value("name").toString().trimmed();
    if (t.name.isEmpty()) { if (err) *err = "name required"; return false; }
    if (!protocolFromString(m.value("protocol").toString(), t.protocol)) {
        if (err) *err = "invalid protocol (syslog_udp|syslog_tls|elasticsearch|splunk_hec|webhook_json)";
        return false;
    }
    t.host = m.value("host").toString().trimmed();
    if (t.host.isEmpty()) { if (err) *err = "host required"; return false; }
    t.port = static_cast<quint16>(m.value("port").toInt());
    if (t.port == 0) t.port = 514;
    t.apiKey    = m.value("api_key").toString();
    if (m.contains("index")) t.index = m.value("index").toString();
    t.enabled   = m.value("enabled", true).toBool();
    t.tlsVerify = m.value("tls_verify", true).toBool();
    {
        QMutexLocker lk(&m_mutex);
        m_targets.erase(std::remove_if(m_targets.begin(), m_targets.end(),   // upsert by name
            [&](const SIEMTarget& x){ return x.name == t.name; }), m_targets.end());
        m_targets.append(t);
        saveTargetsLocked();
    }
    emit logMessage("INFO", QString("[SIEM] Target configured: %1 → %2:%3 (%4)")
                    .arg(t.name, t.host).arg(t.port).arg(protocolToString(t.protocol)));
    return true;
}

bool SIEMConnector::removeTargetPersist(const QString& name)
{
    QMutexLocker lk(&m_mutex);
    const int before = m_targets.size();
    m_targets.erase(std::remove_if(m_targets.begin(), m_targets.end(),
        [&](const SIEMTarget& t){ return t.name == name; }), m_targets.end());
    const bool removed = m_targets.size() != before;
    if (removed) saveTargetsLocked();
    return removed;
}

void SIEMConnector::saveTargetsLocked() const
{
    if (m_configPath.isEmpty()) return;
    QJsonArray arr;
    for (const SIEMTarget& t : m_targets) {
        arr.append(QJsonObject{
            {"name", t.name}, {"protocol", protocolToString(t.protocol)},
            {"host", t.host}, {"port", t.port}, {"api_key", t.apiKey},
            {"index", t.index}, {"enabled", t.enabled},
            {"tls_verify", t.tlsVerify}, {"retries", t.retries},
        });
    }
    QDir().mkpath(QFileInfo(m_configPath).absolutePath());
    QFile f(m_configPath);
    if (f.open(QFile::WriteOnly | QFile::Truncate)) {
        f.write(QJsonDocument(arr).toJson(QJsonDocument::Indented));
        f.close();
        f.setPermissions(QFile::ReadOwner | QFile::WriteOwner);   // 0600 — file holds SIEM API keys
    }
}

bool SIEMConnector::loadTargets()
{
    QString path;
    { QMutexLocker lk(&m_mutex); path = m_configPath; }
    if (path.isEmpty()) return false;
    QFile f(path);
    if (!f.open(QFile::ReadOnly)) return false;
    const QJsonArray arr = QJsonDocument::fromJson(f.readAll()).array();
    f.close();
    QMutexLocker lk(&m_mutex);
    m_targets.clear();
    for (const QJsonValue& v : arr) {
        const QJsonObject o = v.toObject();
        SIEMTarget t;
        t.name = o.value("name").toString();
        protocolFromString(o.value("protocol").toString(), t.protocol);
        t.host = o.value("host").toString();
        t.port = static_cast<quint16>(o.value("port").toInt(514));
        t.apiKey    = o.value("api_key").toString();
        t.index     = o.value("index").toString("sentinel-alerts");
        t.enabled   = o.value("enabled").toBool(true);
        t.tlsVerify = o.value("tls_verify").toBool(true);
        t.retries   = o.value("retries").toInt(3);
        if (!t.name.isEmpty() && !t.host.isEmpty()) m_targets.append(t);
    }
    const int n = m_targets.size();
    if (n > 0) emit logMessage("INFO", QString("[SIEM] Loaded %1 target(s) from %2").arg(n).arg(path));
    return true;
}

void SIEMConnector::sendAlert(const QVariantMap& alert)
{
    QMutexLocker lk(&m_mutex);
    if (m_sendQueue.size() < MAX_QUEUE) {
        QVariantMap evt = alert;
        evt["_event_type"] = "alert";
        evt["_timestamp"]  = QDateTime::currentDateTime().toString(Qt::ISODate);
        m_sendQueue.append(evt);
    }
}

void SIEMConnector::sendEvent(const QVariantMap& event)
{
    QMutexLocker lk(&m_mutex);
    if (m_sendQueue.size() < MAX_QUEUE) {
        QVariantMap evt = event;
        evt["_event_type"] = "event";
        evt["_timestamp"]  = QDateTime::currentDateTime().toString(Qt::ISODate);
        m_sendQueue.append(evt);
    }
}

void SIEMConnector::flush()
{
    processSendQueue();
}

void SIEMConnector::processSendQueue()
{
    QMutexLocker lk(&m_mutex);
    if (m_sendQueue.isEmpty() || m_targets.isEmpty()) return;

    QList<QVariantMap> batch;
    while (!m_sendQueue.isEmpty() && batch.size() < 100)
        batch.append(m_sendQueue.takeFirst());

    QList<SIEMTarget> targets = m_targets;
    lk.unlock();

    for (const SIEMTarget& target : targets) {
        if (!target.enabled) continue;
        for (const QVariantMap& evt : batch) {
            try {
                switch (target.protocol) {
                case SIEMProtocol::SYSLOG_TLS:
                    sendSyslogTLS(target, formatSyslog(formatCEF(evt)));
                    break;
                case SIEMProtocol::SYSLOG_UDP:
                    sendSyslogUDP(target, formatSyslog(formatCEF(evt)));
                    break;
                case SIEMProtocol::ELASTICSEARCH:
                    sendElasticsearch(target, evt);
                    break;
                case SIEMProtocol::SPLUNK_HEC:
                    sendSplunkHEC(target, evt);
                    break;
                case SIEMProtocol::WEBHOOK_JSON:
                    sendWebhook(target, evt);
                    break;
                }
                QMutexLocker lk2(&m_mutex);
                m_sent++;
            } catch (...) {
                QMutexLocker lk2(&m_mutex);
                m_failed++;
            }
        }
    }
}

void SIEMConnector::sendSyslogTLS(const SIEMTarget& t, const QString& msg)
{
    
    QSslSocket sock;
    if (!t.tlsVerify)
        sock.setPeerVerifyMode(QSslSocket::VerifyNone);

    sock.connectToHostEncrypted(t.host, t.port);
    if (!sock.waitForEncrypted(5000)) {
        emit logMessage("WARN", QString("[SIEM] TLS connect failed to %1:%2: %3")
                        .arg(t.host).arg(t.port).arg(sock.errorString()));
        return;
    }

    QByteArray payload = msg.toUtf8();
    QByteArray frame   = QByteArray::number(payload.size()) + " " + payload;
    sock.write(frame);
    sock.waitForBytesWritten(3000);
    sock.disconnectFromHost();
}

void SIEMConnector::sendSyslogUDP(const SIEMTarget& t, const QString& msg)
{
    QUdpSocket sock;
    QByteArray payload = msg.toUtf8().left(1024);  
    sock.writeDatagram(payload, QHostAddress(t.host), t.port);
}

void SIEMConnector::sendElasticsearch(const SIEMTarget& t, const QVariantMap& doc)
{
    QUrl url(QString("https://%1:%2/%3/_doc").arg(t.host).arg(t.port).arg(t.index));
    QNetworkRequest req(url);
    req.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");
    if (!t.apiKey.isEmpty())
        req.setRawHeader("Authorization", ("ApiKey " + t.apiKey).toUtf8());

    QSslConfiguration ssl = QSslConfiguration::defaultConfiguration();
    if (!t.tlsVerify) ssl.setPeerVerifyMode(QSslSocket::VerifyNone);
    req.setSslConfiguration(ssl);

    QJsonObject body = QJsonObject::fromVariantMap(doc);
    body["@timestamp"] = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
    body["host"]       = "sentinel-firewall";

    m_nam->post(req, QJsonDocument(body).toJson(QJsonDocument::Compact));
}

void SIEMConnector::sendSplunkHEC(const SIEMTarget& t, const QVariantMap& event)
{
    QUrl url(QString("https://%1:%2/services/collector/event").arg(t.host).arg(t.port));
    QNetworkRequest req(url);
    req.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");
    req.setRawHeader("Authorization", ("Splunk " + t.apiKey).toUtf8());

    QSslConfiguration ssl = QSslConfiguration::defaultConfiguration();
    if (!t.tlsVerify) ssl.setPeerVerifyMode(QSslSocket::VerifyNone);
    req.setSslConfiguration(ssl);

    QJsonObject body{
        {"time",       QDateTime::currentDateTime().toSecsSinceEpoch()},
        {"host",       "sentinel-firewall"},
        {"source",     "sentinel"},
        {"sourcetype", "sentinel:alert"},
        {"index",      t.index},
        {"event",      QJsonObject::fromVariantMap(event)},
    };
    m_nam->post(req, QJsonDocument(body).toJson(QJsonDocument::Compact));
}

void SIEMConnector::sendWebhook(const SIEMTarget& t, const QVariantMap& payload)
{
    QUrl url(QString("https://%1:%2").arg(t.host).arg(t.port));
    QNetworkRequest req(url);
    req.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");
    if (!t.apiKey.isEmpty())
        req.setRawHeader("Authorization", ("Bearer " + t.apiKey).toUtf8());
    m_nam->post(req, QJsonDocument(QJsonObject::fromVariantMap(payload)).toJson(QJsonDocument::Compact));
}

QString SIEMConnector::formatCEF(const QVariantMap& alert) const
{
    
    QString sev  = alert.value("severity", "5").toString();
    QString name = alert.value("message", alert.value("type", "SecurityEvent")).toString();
    QString sig  = alert.value("rule_id", "0").toString();
    QString src  = alert.value("src_ip",  "").toString();
    QString dst  = alert.value("dst_ip",  "").toString();
    QString proto= alert.value("protocol","").toString();

    QString ext;
    if (!src.isEmpty())   ext += "src=" + src + " ";
    if (!dst.isEmpty())   ext += "dst=" + dst + " ";
    if (!proto.isEmpty()) ext += "proto=" + proto + " ";
    ext += "cs1=" + alert.value("mitre","").toString();

    return QString("CEF:0|SentinelSecurity|SentinelFirewall|4.0|%1|%2|%3|%4")
           .arg(sig, name, sev, ext.trimmed());
}

QString SIEMConnector::formatSyslog(const QString& cef) const
{
    
    return QString("<134>1 %1 sentinel-firewall SentinelFW - - - %2")
           .arg(QDateTime::currentDateTimeUtc().toString(Qt::ISODate), cef);
}

QVariantMap SIEMConnector::statistics() const
{
    QMutexLocker lk(&m_mutex);
    return {
        {"targets",    (int)m_targets.size()},
        {"queue_depth",(int)m_sendQueue.size()},
        {"sent",       m_sent},
        {"failed",     m_failed},
    };
}
