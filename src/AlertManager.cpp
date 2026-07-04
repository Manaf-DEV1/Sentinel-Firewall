// ============================================================================
//  SentinelFirewall 
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#include "AlertManager.h"
#include <QUuid>
#include <QCryptographicHash>
#include <QMutexLocker>
#include <QDateTime>
#include <QNetworkAccessManager>
#include <QNetworkRequest>
#include <QJsonDocument>
#include <QJsonObject>

AlertManager::AlertManager(QObject* parent) : QObject(parent)
{
    m_cleanupTimer = new QTimer(this);
    m_cleanupTimer->setInterval(5 * 60 * 1000);  
    connect(m_cleanupTimer, &QTimer::timeout, this, &AlertManager::cleanupExpired);
    m_cleanupTimer->start();
}

QString AlertManager::ingest(const QString& source, int severity,
                              const QString& title, const QString& description,
                              const QString& srcIP, const QVariantMap& metadata)
{
    QString fp = buildFingerprint(source, title, srcIP);

    QMutexLocker lk(&m_mutex);
    m_totalIngested++;

    for (auto& a : m_alerts) {
        if (a.fingerprint == fp && !a.resolved &&
            a.timestamp.secsTo(QDateTime::currentDateTime()) < 300) {
            a.duplicateCount++;
            m_totalDeduplicated++;
            return a.id;
        }
    }

    if (isSuppressed(fp)) {
        m_totalDeduplicated++;
        return {};
    }

    if (m_alerts.size() >= MAX_ALERTS) {
        
        QStringList toRemove;
        for (auto it = m_alerts.constBegin(); it != m_alerts.constEnd(); ++it) {
            if (it.value().resolved) {
                toRemove.append(it.key());
                if (toRemove.size() >= 100) break;
            }
        }
        for (const QString& id : toRemove) m_alerts.remove(id);
    }

    Alert a;
    a.id          = generateId();
    a.source      = source;
    a.severity    = severity;
    a.priority    = severity >= 4 ? AlertPriority::P1_CRITICAL :
                    severity >= 3 ? AlertPriority::P2_HIGH      :
                    severity >= 2 ? AlertPriority::P3_MEDIUM    :
                                    AlertPriority::P4_LOW;
    a.title       = title;
    a.description = description;
    a.srcIP       = srcIP;
    a.metadata    = metadata;
    a.timestamp   = QDateTime::currentDateTime();
    a.fingerprint = fp;

    a.mitreTechnique = metadata.value("mitre", metadata.value("mitre_technique","")).toString();
    a.entity         = metadata.value("entity", metadata.value("user","")).toString();

    m_alerts[a.id] = a;
    lk.unlock();

    emit alertIngested(a);
    if (severity >= 4) emit criticalAlert(a);
    sendNotifications(a);

    if (severity >= 3)
        emit logMessage(severity >= 4 ? "CRIT" : "WARN",
            QString("[Alert] [%1] %2: %3").arg(source, title, description.left(100)));

    return a.id;
}

void AlertManager::acknowledge(const QString& alertId, const QString& op)
{
    QMutexLocker lk(&m_mutex);
    if (m_alerts.contains(alertId)) {
        m_alerts[alertId].acknowledged = true;
        m_alerts[alertId].metadata["acknowledged_by"] = op;
        m_alerts[alertId].metadata["acknowledged_at"]  =
            QDateTime::currentDateTime().toString(Qt::ISODate);
    }
}

void AlertManager::resolve(const QString& alertId, const QString& resolution)
{
    QMutexLocker lk(&m_mutex);
    if (m_alerts.contains(alertId)) {
        m_alerts[alertId].resolved   = true;
        m_alerts[alertId].resolvedAt = QDateTime::currentDateTime();
        if (!resolution.isEmpty())
            m_alerts[alertId].metadata["resolution"] = resolution;
        m_totalResolved++;
        lk.unlock();
        emit alertResolved(alertId);
    }
}

void AlertManager::suppress(const QString& fingerprint, int minutes)
{
    QMutexLocker lk(&m_mutex);
    m_suppressedUntil[fingerprint] =
        QDateTime::currentDateTime().addSecs(minutes * 60).toMSecsSinceEpoch();
    emit logMessage("INFO", QString("[Alert] Suppressed fingerprint for %1 min: %2")
                    .arg(minutes).arg(fingerprint.left(32)));
}

void AlertManager::escalate(const QString& alertId)
{
    QMutexLocker lk(&m_mutex);
    if (!m_alerts.contains(alertId)) return;
    Alert a = m_alerts[alertId];
    a.severity = qMin(4, a.severity + 1);
    a.priority = AlertPriority::P1_CRITICAL;
    m_alerts[alertId] = a;
    lk.unlock();
    emit criticalAlert(a);
    sendNotifications(a);
    emit logMessage("WARN", "[Alert] Escalated to P1: " + a.title);
}

void AlertManager::sendNotifications(const Alert& alert)
{
    
    if ((int)alert.priority > (int)AlertPriority::P2_HIGH) return;

    QJsonObject payload{
        {"id",          alert.id},
        {"source",      alert.source},
        {"severity",    alert.severity},
        {"title",       alert.title},
        {"description", alert.description.left(500)},
        {"src_ip",      alert.srcIP},
        {"timestamp",   alert.timestamp.toString(Qt::ISODate)},
        {"mitre",       alert.mitreTechnique},
    };

    if (m_slackEnabled && !m_slackUrl.isEmpty()) {
        QString emoji = alert.severity >= 4 ? "🔴" : "🟠";
        QJsonObject slack{
            {"text", QString("%1 *[%2]* %3\n>%4\n>Source: %5 | IP: %6")
                     .arg(emoji, alert.source, alert.title,
                          alert.description.left(200), alert.source, alert.srcIP)}
        };
        QNetworkAccessManager* nam = new QNetworkAccessManager();
        QNetworkRequest req{QUrl(m_slackUrl)};
        req.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");
        nam->post(req, QJsonDocument(slack).toJson(QJsonDocument::Compact));
        QObject::connect(nam, &QNetworkAccessManager::finished,
                         nam, &QNetworkAccessManager::deleteLater);
    }

    if (m_webhookEnabled && !m_webhookUrl.isEmpty()) {
        QNetworkAccessManager* nam = new QNetworkAccessManager();
        QNetworkRequest req{QUrl(m_webhookUrl)};
        req.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");
        nam->post(req, QJsonDocument(payload).toJson(QJsonDocument::Compact));
        QObject::connect(nam, &QNetworkAccessManager::finished,
                         nam, &QNetworkAccessManager::deleteLater);
    }
}

void AlertManager::cleanupExpired()
{
    QMutexLocker lk(&m_mutex);
    qint64 now = QDateTime::currentMSecsSinceEpoch();

    for (auto it = m_suppressedUntil.begin(); it != m_suppressedUntil.end(); ) {
        if (it.value() < now) it = m_suppressedUntil.erase(it);
        else                  ++it;
    }

    qint64 cutoff = now - 7LL * 24 * 60 * 60 * 1000;
    for (auto it = m_alerts.begin(); it != m_alerts.end(); ) {
        if (it.value().resolved &&
            it.value().resolvedAt.toMSecsSinceEpoch() < cutoff)
            it = m_alerts.erase(it);
        else
            ++it;
    }
}

QString AlertManager::buildFingerprint(const QString& source, const QString& title,
                                        const QString& srcIP) const
{
    return QCryptographicHash::hash(
        (source + title + srcIP).toUtf8(),
        QCryptographicHash::Sha1).toHex().left(20);
}

bool AlertManager::isSuppressed(const QString& fp) const
{
    auto it = m_suppressedUntil.find(fp);
    if (it == m_suppressedUntil.constEnd()) return false;
    return it.value() > QDateTime::currentMSecsSinceEpoch();
}

QString AlertManager::generateId() const
{
    return QUuid::createUuid().toString(QUuid::WithoutBraces).left(16);
}

QList<Alert> AlertManager::activeAlerts() const
{
    QMutexLocker lk(&m_mutex);
    QList<Alert> out;
    for (const Alert& a : m_alerts)
        if (!a.resolved) out.append(a);
    std::sort(out.begin(), out.end(),
              [](const Alert& a, const Alert& b){ return a.severity > b.severity; });
    return out;
}

QList<Alert> AlertManager::recentAlerts(int max) const
{
    QMutexLocker lk(&m_mutex);
    QList<Alert> all = m_alerts.values();
    std::sort(all.begin(), all.end(),
              [](const Alert& a, const Alert& b){ return a.timestamp > b.timestamp; });
    return all.mid(0, max);
}

Alert AlertManager::getAlert(const QString& id) const
{
    QMutexLocker lk(&m_mutex);
    return m_alerts.value(id);
}

int AlertManager::activeCount() const
{
    QMutexLocker lk(&m_mutex);
    int n = 0;
    for (const Alert& a : m_alerts) if (!a.resolved) n++;
    return n;
}

int AlertManager::criticalCount() const
{
    QMutexLocker lk(&m_mutex);
    int n = 0;
    for (const Alert& a : m_alerts) if (!a.resolved && a.severity >= 4) n++;
    return n;
}

void AlertManager::setEmailNotify(bool on, const QString& addr)
{
    m_emailEnabled = on;
    m_emailAddress = addr;
}

void AlertManager::setWebhookNotify(bool on, const QString& url)
{
    m_webhookEnabled = on;
    m_webhookUrl     = url;
}

void AlertManager::setSlackNotify(bool on, const QString& url)
{
    m_slackEnabled = on;
    m_slackUrl     = url;
}

QVariantMap AlertManager::statistics() const
{
    QMutexLocker lk(&m_mutex);
    return {
        {"total_ingested",     m_totalIngested},
        {"total_deduplicated", m_totalDeduplicated},
        {"total_resolved",     m_totalResolved},
        {"active_alerts",      activeCount()},
        {"critical_active",    criticalCount()},
        {"suppressed_rules",   (int)m_suppressedUntil.size()},
        {"total_in_db",        (int)m_alerts.size()},
    };
}
