// ============================================================================
//  SentinelFirewall v9.4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#pragma once

#include <QObject>
#include <QTimer>
#include <QMutex>
#include <QHash>
#include <QSet>
#include <QList>
#include <QStringList>
#include <QVariantMap>
#include <QVariantList>
#include <QDateTime>

class FirewallEngine;
class AutoIsolation;
class ForensicTimeline;
class PostExploitLogger;
class CheckpointEngine;
class SOAREngine;
class AlertManager;

enum class XDRIncidentStatus {
    NEW, INVESTIGATING, CONTAINED, RESOLVED, ARCHIVED, FALSE_POSITIVE
};

enum class KillChainPhase {
    RECON,
    INITIAL_ACCESS,
    EXECUTION,
    PERSISTENCE,
    PRIVILEGE_ESCALATION,
    DEFENSE_EVASION,
    CREDENTIAL_ACCESS,
    DISCOVERY,
    LATERAL_MOVEMENT,
    COLLECTION,
    COMMAND_AND_CONTROL,
    EXFILTRATION,
    IMPACT,
    UNKNOWN
};

struct XDREvent {
    QString id;
    QString sourceEngine;
    QString eventType;
    QString severity;

    QString srcIp;
    QString dstIp;
    int     dstPort = 0;
    QString user;
    QString hostname;
    QString fileHash;
    QString filePath;
    QString processName;
    QString domain;
    QString tlsJa4;
    QString tlsJa3;

    QStringList mitreTactics;
    QStringList mitreTechniques;
    KillChainPhase phase = KillChainPhase::UNKNOWN;

    QString description;
    QHash<QString, QString> metadata;
    QDateTime ts;

    QSet<QString> entities() const;
};

struct XDRIncident {
    QString id;
    QString title;
    int     severity = 0;
    XDRIncidentStatus status = XDRIncidentStatus::NEW;

    QStringList contributingEngines;
    QStringList sources;
    QStringList affectedEntities;
    QSet<QString> mitreTactics;
    QSet<QString> mitreTechniques;
    QSet<int>     phasesObserved;
    int killChainProgression = 0;
    QString killChainNarrative;

    QList<XDREvent> events;
    QVariantList    eventsLegacy;
    QStringList     iocs;

    QString summary;
    QString rationale;

    QDateTime firstSeen;
    QDateTime lastSeen;
    qint64    timeSpanSec = 0;
    double    timeDensity = 0.0;

    bool autoResponseTriggered = false;
    QStringList responseActions;
    bool resolved = false;
    QString resolvedBy;
    QString resolution;
};

class XDREngine : public QObject {
    Q_OBJECT
public:
    explicit XDREngine(QObject* parent = nullptr);
    ~XDREngine();

    void setFirewallEngine(FirewallEngine* fw);
    void setAutoIsolation(AutoIsolation* a);
    void setForensicTimeline(ForensicTimeline* t);
    void setPostExploitLogger(PostExploitLogger* p);
    void setCheckpointEngine(CheckpointEngine* c);
    void setSOAREngine(SOAREngine* s);
    void setAlertManager(AlertManager* a);

    void   ingestEvent(const QString& source, const QVariantMap& event);
    void   ingestStructuredEvent(const XDREvent& e);
    void   correlate(const QVariantMap& contextSnapshot);

    void   setCorrelationWindowSec(int s);
    void   setMinEventsForIncident(int n);
    void   setMinEnginesForIncident(int n);
    void   setAutoResponseThreshold(int sev);
    void   enableAutoResponse(bool on);

    void   start();
    void   stop();
    bool   isRunning() const;
    void   correlateNow();

    bool   resolveIncident(const QString& id, const QString& by, const QString& note);
    bool   markFalsePositive(const QString& id, const QString& by);
    QList<XDRIncident> activeIncidents() const;
    QList<XDRIncident> recentIncidents(int limit = 100) const;
    XDRIncident        findIncident(const QString& id) const;

    QVariantMap statistics() const;
    QVariantMap stats() const { return statistics(); }

signals:
    void incidentCreated(const XDRIncident& incident);
    void incidentUpdated(const XDRIncident& incident);
    void incidentResolved(const XDRIncident& incident);
    void killChainProgression(const QString& incidentId, int phasesObserved);
    void autoResponseTriggered(const QString& incidentId, const QStringList& actions);
    void logMessage(const QString& level, const QString& msg);

private slots:
    void correlationCycle();

private:
    void   correlateGraphBased();
    QList<QList<int>> findConnectedComponents(const QList<XDREvent>& events);
    int    scoreCandidate(const QList<XDREvent>& component, double& timeDensityOut, int& phasesOut) const;
    XDRIncident buildIncidentFromComponent(const QList<XDREvent>& component, int score, double density, int phases);
    KillChainPhase phaseFromMitreTactic(const QString& tactic) const;
    QString phaseString(KillChainPhase p) const;
    QString killChainStringFromPhases(const QSet<int>& phases) const;
    XDREvent legacyMapToEvent(const QString& source, const QVariantMap& m) const;
    int    severityToScore(const QString& sev) const;
    QString incidentStatusString(XDRIncidentStatus s) const;
    void   considerMergeOrCreate(const XDRIncident& candidate);
    void   triggerAutoResponse(XDRIncident& inc);
    void   recordToTimeline(const XDRIncident& inc);
    void   reportPostExploit(const XDRIncident& inc);

    bool m_running = false;
    int  m_correlationWindowSec = 600;
    int  m_minEventsForIncident = 3;
    int  m_minEnginesForIncident = 2;
    int  m_autoResponseThreshold = 70;
    bool m_autoResponseEnabled = true;
    bool m_alreadyStarted = false;

    FirewallEngine*    m_fw = nullptr;
    AutoIsolation*     m_isolation = nullptr;
    ForensicTimeline*  m_timeline = nullptr;
    PostExploitLogger* m_postExploit = nullptr;
    CheckpointEngine*  m_checkpoint = nullptr;
    SOAREngine*        m_soar = nullptr;
    AlertManager*      m_alerts = nullptr;

    mutable QMutex     m_mutex;
    QTimer*            m_corrTimer = nullptr;
    QList<XDREvent>    m_eventBuffer;
    QList<XDRIncident> m_incidents;
    QHash<QString, int> m_entityToIncidentIdx;

    qint64 m_eventsIngested  = 0;
    qint64 m_incidentsCreated = 0;
    qint64 m_incidentsResolved = 0;
    qint64 m_autoResponsesTriggered = 0;
    qint64 m_correlationCycles = 0;

    static constexpr int MAX_BUFFER  = 50000;
    static constexpr int MAX_HISTORY = 5000;
};
