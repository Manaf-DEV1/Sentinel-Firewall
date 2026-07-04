// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#pragma once

#include <QObject>
#include <QTimer>
#include <QMutex>
#include <QVariantMap>
#include <QVariantList>
#include <QDateTime>
#include <QSet>

enum class AlertPriority { P4_LOW=4, P3_MEDIUM=3, P2_HIGH=2, P1_CRITICAL=1 };

struct Alert {
    QString       id;
    QString       source;          
    AlertPriority priority;
    int           severity    = 0; 
    QString       title;
    QString       description;
    QString       srcIP;
    QString       dstIP;
    QString       entity;          
    QString       mitreTechnique;
    QVariantMap   metadata;
    QDateTime     timestamp;
    QDateTime     resolvedAt;
    bool          resolved    = false;
    bool          acknowledged= false;
    int           duplicateCount = 0;
    QString       fingerprint;     
};

class AlertManager : public QObject {
    Q_OBJECT
public:
    explicit AlertManager(QObject* parent = nullptr);

    QString ingest(const QString& source, int severity, const QString& title,
                   const QString& description, const QString& srcIP = "",
                   const QVariantMap& metadata = {});

    void    acknowledge(const QString& alertId, const QString& operator_name = "");
    void    resolve(const QString& alertId, const QString& resolution = "");
    void    suppress(const QString& fingerprint, int minutes = 60);
    void    escalate(const QString& alertId);

    QList<Alert>   activeAlerts()  const;
    QList<Alert>   recentAlerts(int max = 200) const;
    Alert          getAlert(const QString& id) const;
    int            activeCount()   const;
    int            criticalCount() const;

    QVariantMap    statistics() const;

    void   setEmailNotify(bool on, const QString& address = "");
    void   setWebhookNotify(bool on, const QString& url = "");
    void   setSlackNotify(bool on, const QString& webhookUrl = "");

signals:
    void alertIngested(const Alert& alert);
    void criticalAlert(const Alert& alert);
    void alertResolved(const QString& alertId);
    void logMessage(const QString& level, const QString& msg);

private slots:
    void cleanupExpired();
    void sendNotifications(const Alert& alert);

private:
    QString  buildFingerprint(const QString& src, const QString& title,
                               const QString& srcIP) const;
    bool     isSuppressed(const QString& fp) const;
    QString  generateId() const;

    mutable QMutex          m_mutex;
    QMap<QString, Alert>    m_alerts;           
    QMap<QString, qint64>   m_suppressedUntil;  
    QTimer*                 m_cleanupTimer  = nullptr;

    bool    m_emailEnabled   = false;
    QString m_emailAddress;
    bool    m_webhookEnabled = false;
    QString m_webhookUrl;
    bool    m_slackEnabled   = false;
    QString m_slackUrl;

    qint64  m_totalIngested  = 0;
    qint64  m_totalDeduplicated = 0;
    qint64  m_totalResolved  = 0;
    static constexpr int MAX_ALERTS = 10000;
};
