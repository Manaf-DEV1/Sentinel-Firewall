// ============================================================================
//  SentinelFirewall v9.10
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================
#pragma once
#include <QObject>
#include <QString>
#include <QStringList>
#include <QHash>
#include <QSet>
#include <QMutex>
#include <QTimer>
#include <QDateTime>
#include <QVariantMap>
#include <QList>

class FirewallEngine;
class XDREngine;
class PostExploitLogger;

struct TimelineEvent {
    QString id;
    QDateTime timestamp;
    QDateTime ingestTimestamp;
    QString sourceEngine;
    QString eventType;
    QString severity;
    QString actor;
    QString target;
    QString description;
    QString correlationId;
    QHash<QString, QString> metadata;
    qint64 skewMs = 0;
    QSet<QString> entitiesCache;
};

struct TimelineQuery {
    QDateTime from;
    QDateTime to;
    QString actor;
    QString target;
    QString sourceEngine;
    QString severity;
    QString eventType;
    QString textContains;
    int limit = 1000;
};

struct IncidentChain {
    QString incidentId;
    QDateTime startTime;
    QDateTime endTime;
    qint64    durationSec = 0;
    QString summary;
    QString rootCause;
    QStringList involvedActors;
    QStringList involvedTargets;
    QStringList engineSources;
    QSet<QString> entities;
    QList<TimelineEvent> events;
    int severity = 0;
    int compositeScore = 0;
    double eventDensity = 0.0;
    QString narrativeMITRE;
};

struct STIXIndicator {
    QString type;
    QString value;
    QString pattern;
    QString name;
    QString description;
    QStringList killChainPhases;
    int confidence = 50;
    QDateTime firstSeen;
    QDateTime lastSeen;
};

class ForensicTimeline : public QObject {
    Q_OBJECT
public:
    explicit ForensicTimeline(QObject* parent = nullptr);
    ~ForensicTimeline();

    void setFirewallEngine(FirewallEngine* fw);
    void setXDREngine(XDREngine* x);
    void setPostExploitLogger(PostExploitLogger* p);

    void setPersistencePath(const QString& path);
    void setPersistenceIntervalSec(int sec);
    void setMaxEvents(int n);
    void setTimeSkewToleranceSec(int sec);
    void setCorrelationWindowSec(int sec);

    void start();
    void stop();
    bool isRunning() const;

    void recordEvent(const TimelineEvent& e);
    void recordEvent(const QString& sourceEngine, const QString& eventType,
                     const QString& severity, const QString& actor,
                     const QString& target, const QString& description,
                     const QHash<QString, QString>& metadata = {});

    QList<TimelineEvent> events(const QDateTime& from, const QDateTime& to) const;
    QList<TimelineEvent> query(const TimelineQuery& q) const;
    QList<TimelineEvent> eventsByActor(const QString& actor, int limit = 500) const;
    QList<TimelineEvent> eventsByTarget(const QString& target, int limit = 500) const;
    QList<TimelineEvent> eventsByEngine(const QString& engine, int limit = 500) const;
    QList<TimelineEvent> eventsByCorrelationId(const QString& cid) const;
    QList<TimelineEvent> eventsContaining(const QString& text, int limit = 500) const;

    QList<IncidentChain> reconstructIncidents(int withinSeconds = 300, int minEvents = 3);
    QList<IncidentChain> reconstructIncidentsByGraph(int windowSec, int minEvents);
    QList<IncidentChain> recentIncidents(int limit = 100) const;

    int  importFromPlasoCSV(const QString& filePath);
    bool exportToPlasoCSV(const QString& filePath) const;
    bool exportToJSONL(const QString& filePath) const;
    bool exportToSTIX21(const QString& filePath) const;
    bool exportToOpenIOC(const QString& filePath, const QString& iocId = QString()) const;
    bool exportToSyslogCEF(const QString& filePath) const;

    void detectTimeSkew();
    void clearEventsOlderThan(const QDateTime& cutoff);

    QVariantMap stats() const;

signals:
    void logMessage(const QString& level, const QString& msg);
    void incidentDetected(const IncidentChain& chain);
    void eventRateAnomaly(const QString& engine, int eventsLastMinute);
    void persistenceUpdated(int eventsSaved);

private slots:
    void onPersistenceTimer();
    void onRateCheckTimer();

private:
    QSet<QString> extractEntities(const TimelineEvent& e) const;
    int  scoreIncident(const IncidentChain& c) const;
    QString incidentMITRENarrative(const IncidentChain& c) const;
    QString severityRank(const QString& s) const;
    int  severityScore(const QString& s) const;
    bool savePersistence();
    bool loadPersistence();
    void recomputeIncidentScore(IncidentChain& c) const;
    QString stixPatternForEntity(const QString& entity) const;
    QString stripUnsafeXml(const QString& s) const;

    bool m_running = false;
    int  m_maxEvents = 50000;
    int  m_correlationWindowSec = 300;
    int  m_skewToleranceSec = 60;
    int  m_persistenceIntervalSec = 300;
    QString m_persistencePath = "/var/lib/sentinel/forensic_timeline.jsonl";

    QTimer* m_persistenceTimer = nullptr;
    QTimer* m_rateCheckTimer = nullptr;

    FirewallEngine*    m_fw = nullptr;
    XDREngine*         m_xdr = nullptr;
    PostExploitLogger* m_postExploit = nullptr;

    mutable QMutex m_mutex;
    QList<TimelineEvent> m_events;
    QList<IncidentChain> m_incidents;
    QHash<QString, qint64> m_engineSkewMs;
    QHash<QString, QList<qint64>> m_engineRecentEventTimes;
    qint64 m_eventsRecorded = 0;
    qint64 m_incidentsBuilt  = 0;
    qint64 m_persistenceWrites = 0;
    qint64 m_skewDetected   = 0;
};
