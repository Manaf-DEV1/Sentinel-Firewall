// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#pragma once

#include <QObject>
#include <QTimer>
#include <QMutex>
#include <QSet>
#include <QMap>
#include <QList>
#include <QVariantMap>
#include <QVariantList>
#include <QDateTime>
#include <QDate>

struct EntityProfile {
    QString  entity;
    QDateTime lastSeen;
    QDateTime lastAnomalyAt;

    QMap<int,quint64>  bytesPerTimeBin;        
    QMap<int,int>      connectionsPerTimeBin;  

    double  avgBytesPerHour     = 0.0;
    double  bytesVariance       = 0.0;
    double  anomalyScore        = 0.0;

    QSet<QString>  usualDstIPs;
    QSet<int>      usualPorts;
    QSet<int>      usualLoginHours;     
    QSet<int>      usualLoginDays;      
    QSet<QString>  usualLoginIPs;
    QSet<QString>  knownLoginIPs;       

    int    authSuccessLast24h       = 0;
    int    failedAuthLast24h        = 0;
    QList<QDateTime> recentFailTimestamps;  

    int    totalFileOps             = 0;
    int    fileDeleteCount          = 0;
    int    fileEncryptCount         = 0;   
    int    largeFileTransferCount   = 0;

    int    suspiciousProcessLaunches= 0;

    int    observationMinutes       = 0;
    qint64 totalEvents              = 0;
    int    alertCount               = 0;
    bool   baselineReady            = false;
};

class UEBAEngine : public QObject {
    Q_OBJECT
public:
    explicit UEBAEngine(QObject* parent = nullptr);
    ~UEBAEngine();

    void start();
    void stop();

    void recordNetworkEvent(const QString& entity, const QString& dstIP,
                            int port, quint64 bytes);
    void recordAuthEvent(const QString& user, const QString& srcIP,
                         bool success, const QString& method);
    void recordFileEvent(const QString& entity, const QString& filePath,
                         const QString& operation, quint64 bytes);
    void recordProcessEvent(const QString& entity, const QString& processName,
                            const QString& cmdline, int pid);

    QVariantMap  entityProfile(const QString& entity) const;
    QVariantList topRiskyEntities(int n = 20) const;
    QVariantMap  featureVector(const QString& entity) const;  
    QVariantMap  statistics() const;
    void         exportProfiles(const QString& path) const;

    static constexpr double ALERT_THRESHOLD = 0.65;

signals:
    void anomalyDetected(const QString& entity, const QString& type,
                         double score, const QString& context);
    void highRiskEntityDetected(const QString& entity, double score);
    void logMessage(const QString& level, const QString& msg);

private slots:
    void analysisCycle();
    void dailyReset();

private:
    QString buildAnomalyContext(const EntityProfile& ep, const QStringList& reasons) const;
    // Bounded accessor for m_profiles — caller MUST hold m_mutex. Caps the map and
    // evicts the stalest entity so an attacker who can spray distinct entity keys
    // can't grow it without bound (OOM).
    EntityProfile& profileRefLocked(const QString& entity);

    mutable QMutex              m_mutex;
    bool                        m_running = false;
    QMap<QString,EntityProfile> m_profiles;
    QTimer*                     m_analysisTimer    = nullptr;
    QTimer*                     m_dailyResetTimer  = nullptr;

    qint64  m_eventsTotal   = 0;
    qint64  m_alertsTotal   = 0;
};
