// ============================================================================
//  SentinelFirewall v4 — FleetConnector
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================
#include "FleetConnector.h"
#include <QNetworkReply>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSslConfiguration>
#include <QMutexLocker>
#include <QUuid>
#include <QFile>
#include <QDir>
#include <QFileInfo>
#include <QSysInfo>

static const char* kFleetVersion = "4.0";

FleetConnector::FleetConnector(QObject* parent) : QObject(parent)
{
    m_nam   = new QNetworkAccessManager(this);
    m_timer = new QTimer(this);
    connect(m_timer, &QTimer::timeout, this, &FleetConnector::onHeartbeatTimer);
}

FleetConnector::~FleetConnector() { stop(); }

void FleetConnector::setManagerUrl(const QString& url)        { QMutexLocker lk(&m_mutex); m_managerUrl = url; }
void FleetConnector::setEnrollmentToken(const QString& token) { QMutexLocker lk(&m_mutex); m_enrollToken = token; }
void FleetConnector::setConfigPath(const QString& path)       { QMutexLocker lk(&m_mutex); m_configPath = path; }
void FleetConnector::setVerifyTls(bool on)                    { QMutexLocker lk(&m_mutex); m_verifyTls = on; }
void FleetConnector::setStatusProvider(std::function<QVariantMap()> fn) { m_statusProvider = std::move(fn); }
void FleetConnector::setHeartbeatIntervalSec(int s)           { QMutexLocker lk(&m_mutex); m_intervalSec = qMax(15, s); }

bool FleetConnector::isEnrolled() const { QMutexLocker lk(&m_mutex); return m_enrolled; }

void FleetConnector::start()
{
    QString url;
    { QMutexLocker lk(&m_mutex); url = m_managerUrl; }
    if (url.isEmpty()) {
        emit logMessage("INFO", "[Fleet] No manager URL set (SENTINEL_FLEET_URL) — standalone mode.");
        return;
    }
    loadIdentity();
    bool enrolled; int interval;
    { QMutexLocker lk(&m_mutex); enrolled = m_enrolled; interval = m_intervalSec; }
    if (!enrolled) enroll();
    m_timer->start(interval * 1000);
    emit logMessage("INFO", QString("[Fleet] Connector started — manager=%1, heartbeat=%2s")
                    .arg(url).arg(interval));
}

void FleetConnector::stop()
{
    if (m_timer) m_timer->stop();
}

void FleetConnector::configure(const QString& managerUrl, const QString& token, bool verifyTls)
{
    {
        QMutexLocker lk(&m_mutex);
        m_managerUrl = managerUrl.trimmed();
        m_enrollToken = token;
        m_verifyTls = verifyTls;
        // A new manager/token means re-enrollment.
        m_enrolled = false;
        m_applianceKey.clear();
    }
    emit logMessage("INFO", "[Fleet] Reconfigured by operator — re-enrolling.");
    m_timer->stop();
    start();
}

QNetworkRequest FleetConnector::managerRequest(const QString& path, bool withAuth) const
{
    // m_mutex is held by the caller where needed; this only reads config copies.
    QNetworkRequest req{QUrl(m_managerUrl + path)};
    req.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");
    if (withAuth && !m_applianceKey.isEmpty())
        req.setRawHeader("Authorization", ("Bearer " + m_applianceKey).toUtf8());
    if (m_managerUrl.startsWith("https")) {
        QSslConfiguration ssl = QSslConfiguration::defaultConfiguration();
        // Default: verify the manager's certificate (enterprise PKI). Operators may
        // disable verification only for a self-signed lab manager.
        ssl.setPeerVerifyMode(m_verifyTls ? QSslSocket::VerifyPeer : QSslSocket::VerifyNone);
        req.setSslConfiguration(ssl);
    }
    return req;
}

void FleetConnector::enroll()
{
    QString id, token; QNetworkRequest req;
    {
        QMutexLocker lk(&m_mutex);
        if (m_managerUrl.isEmpty()) return;
        if (m_applianceId.isEmpty())
            m_applianceId = QUuid::createUuid().toString(QUuid::WithoutBraces);
        id = m_applianceId; token = m_enrollToken;
        req = managerRequest("/api/v1/fleet/enroll", /*withAuth=*/false);
    }
    const QJsonObject body{
        {"appliance_id", id},
        {"hostname",     QSysInfo::machineHostName()},
        {"version",      kFleetVersion},
        {"token",        token},
    };
    QNetworkReply* r = m_nam->post(req, QJsonDocument(body).toJson(QJsonDocument::Compact));
    connect(r, &QNetworkReply::finished, this, [this, r]() {
        r->deleteLater();
        if (r->error() != QNetworkReply::NoError) {
            emit logMessage("WARN", "[Fleet] Enrollment failed: " + r->errorString());
            return;
        }
        const QJsonObject o = QJsonDocument::fromJson(r->readAll()).object();
        const QString key = o.value("appliance_key").toString();
        if (key.isEmpty()) {
            emit logMessage("WARN", "[Fleet] Enrollment rejected (no appliance_key returned).");
            return;
        }
        QString id;
        {
            QMutexLocker lk(&m_mutex);
            m_applianceKey = key;
            if (!o.value("appliance_id").toString().isEmpty())
                m_applianceId = o.value("appliance_id").toString();
            m_enrolled = true;
            id = m_applianceId;
            saveIdentity();
        }
        emit logMessage("INFO", "[Fleet] Enrolled with manager as appliance " + id);
        emit enrolled(id);
        sendHeartbeat();   // first beat immediately so the console shows us online
    });
}

void FleetConnector::onHeartbeatTimer()
{
    bool enrolled;
    { QMutexLocker lk(&m_mutex); enrolled = m_enrolled; }
    if (!enrolled) { enroll(); return; }   // keep retrying enrollment until it sticks
    sendHeartbeat();
    pullPolicy();
}

void FleetConnector::sendHeartbeat()
{
    QString id; QNetworkRequest req;
    {
        QMutexLocker lk(&m_mutex);
        if (!m_enrolled || m_managerUrl.isEmpty()) return;
        id = m_applianceId;
        req = managerRequest("/api/v1/fleet/heartbeat", /*withAuth=*/true);
    }
    QJsonObject body{
        {"appliance_id", id},
        {"ts",           QDateTime::currentDateTimeUtc().toString(Qt::ISODate)},
    };
    if (m_statusProvider)
        body["status"] = QJsonObject::fromVariantMap(m_statusProvider());
    QNetworkReply* r = m_nam->post(req, QJsonDocument(body).toJson(QJsonDocument::Compact));
    connect(r, &QNetworkReply::finished, this, [this, r]() {
        r->deleteLater();
        QMutexLocker lk(&m_mutex);
        if (r->error() != QNetworkReply::NoError) {
            ++m_heartbeatsFailed;
            // Don't spam: only log the first failure of a streak.
            if (m_heartbeatsFailed == 1 || (m_heartbeatsFailed % 60) == 0)
                emit logMessage("WARN", "[Fleet] Heartbeat failed: " + r->errorString());
            return;
        }
        ++m_heartbeatsSent;
        m_heartbeatsFailed = 0;
        m_lastContact = QDateTime::currentDateTime();
    });
}

void FleetConnector::pullPolicy()
{
    QNetworkRequest req;
    {
        QMutexLocker lk(&m_mutex);
        if (!m_enrolled || m_managerUrl.isEmpty()) return;
        req = managerRequest("/api/v1/fleet/policy?appliance_id=" + m_applianceId, /*withAuth=*/true);
    }
    QNetworkReply* r = m_nam->get(req);
    connect(r, &QNetworkReply::finished, this, [this, r]() {
        r->deleteLater();
        if (r->error() != QNetworkReply::NoError) return;      // 204/transient — quiet
        const QByteArray raw = r->readAll();
        if (raw.trimmed().isEmpty()) return;
        const QJsonObject o = QJsonDocument::fromJson(raw).object();
        const QString policyId = o.value("policy_id").toString();
        if (policyId.isEmpty()) return;
        {
            QMutexLocker lk(&m_mutex);
            if (policyId == m_lastPolicyId) return;            // nothing new
            m_lastPolicyId = policyId;
        }
        const QVariantMap policy = o.value("policy").toObject().toVariantMap();
        // NOTE: we deliberately do NOT apply policy here. Applying remote config is
        // the same risk class as CommanderAutoFix, so it goes through a separate,
        // structured-and-validated apply path. For now we surface it for review.
        emit logMessage("INFO", QString("[Fleet] New policy received from manager (id=%1, %2 key(s)) — "
                                        "held for validated apply.").arg(policyId).arg(policy.size()));
        emit policyReceived(policyId, policy);
    });
}

void FleetConnector::loadIdentity()
{
    QString path;
    { QMutexLocker lk(&m_mutex); path = m_configPath; }
    QFile f(path);
    if (!f.open(QFile::ReadOnly)) return;
    const QJsonObject o = QJsonDocument::fromJson(f.readAll()).object();
    f.close();
    QMutexLocker lk(&m_mutex);
    m_applianceId  = o.value("appliance_id").toString();
    m_applianceKey = o.value("appliance_key").toString();
    m_enrolled     = !m_applianceKey.isEmpty();
}

void FleetConnector::saveIdentity() const   // m_mutex held by caller
{
    if (m_configPath.isEmpty()) return;
    const QJsonObject o{
        {"appliance_id",  m_applianceId},
        {"appliance_key", m_applianceKey},
        {"manager_url",   m_managerUrl},
    };
    QDir().mkpath(QFileInfo(m_configPath).absolutePath());
    QFile f(m_configPath);
    if (f.open(QFile::WriteOnly | QFile::Truncate)) {
        f.write(QJsonDocument(o).toJson(QJsonDocument::Indented));
        f.close();
        f.setPermissions(QFile::ReadOwner | QFile::WriteOwner);   // 0600 — holds the appliance key
    }
}

QVariantMap FleetConnector::statistics() const
{
    QMutexLocker lk(&m_mutex);
    return {
        {"configured",        !m_managerUrl.isEmpty()},
        {"manager_url",       m_managerUrl},
        {"enrolled",          m_enrolled},
        {"appliance_id",      m_applianceId},
        {"verify_tls",        m_verifyTls},
        {"heartbeats_sent",   m_heartbeatsSent},
        {"heartbeats_failed", m_heartbeatsFailed},
        {"last_contact",      m_lastContact.isValid() ? m_lastContact.toString(Qt::ISODate) : QString()},
        {"last_policy_id",    m_lastPolicyId},
    };
}
