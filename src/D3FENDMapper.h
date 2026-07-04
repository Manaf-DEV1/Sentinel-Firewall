// ============================================================================
//  SentinelFirewall v9.16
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
#include <QDateTime>
#include <QVariantMap>
#include <QList>

class FirewallEngine;
class ForensicTimeline;
class PostExploitLogger;

enum class DefendTactic {
    UNKNOWN_TACTIC,
    HARDEN,
    DETECT,
    ISOLATE,
    DECEIVE,
    EVICT,
    RESTORE,
    MODEL
};

struct DefendTechnique {
    QString id;
    QString name;
    DefendTactic tactic = DefendTactic::UNKNOWN_TACTIC;
    QString tacticStr;
    QString description;
    QStringList sentinelEngines;
    QStringList counteredAttackTechniques;
    QString implementationStatus;
    int    coverageStrength = 50;
    QDateTime  lastUpdated;
};

struct D3FENDCountermeasure {
    QString id;
    QString name;
    QString tactic;
    QString description;
    QString sentinelEngineThatProvides;
};

struct CoverageReport {
    int    attackTechniquesQueried = 0;
    int    attackTechniquesCovered = 0;
    int    attackTechniquesUncovered = 0;
    int    d3fendCountermeasuresEngaged = 0;
    int    sentinelEnginesEngaged = 0;
    double coveragePercent = 0.0;
    int    coverageScore = 0;
    QStringList uncoveredTechniques;
    QStringList enginesEngaged;
    QHash<QString, int> coverageByTactic;
    QDateTime  generatedAt;
};

class D3FENDMapper : public QObject {
    Q_OBJECT
public:
    explicit D3FENDMapper(QObject* parent = nullptr);
    ~D3FENDMapper();

    void setFirewallEngine(FirewallEngine* fw);
    void setForensicTimeline(ForensicTimeline* t);
    void setPostExploitLogger(PostExploitLogger* p);
    void setPersistencePath(const QString& path);
    void setKnowledgeGraphPath(const QString& path);

    void start();
    void stop();
    bool isRunning() const;

    QList<D3FENDCountermeasure> countermeasuresFor(const QString& mitreAttackTechnique) const;
    QList<D3FENDCountermeasure> countermeasuresForAll(const QStringList& techniques) const;
    QStringList                 sentinelEnginesEngagedFor(const QStringList& techniques) const;
    QString                     coverageReport(const QStringList& techniques) const;

    CoverageReport detailedCoverageReport(const QStringList& techniques) const;
    QStringList gapAnalysis(const QStringList& techniques) const;
    int  coverageScore(const QStringList& techniques) const;
    QStringList techniquesByTactic(DefendTactic tactic) const;
    QStringList techniquesByEngine(const QString& engine) const;
    QStringList enginesProviding(const QString& d3fendId) const;
    QStringList attackTechniquesCountered(const QString& d3fendId) const;
    QStringList allMappedAttackTechniques() const;
    QStringList allDefendTechniques() const;
    DefendTechnique defendTechniqueById(const QString& d3fendId) const;
    QVariantMap matrixCoverage() const;

    bool addCustomMapping(const QString& attackTechnique, const QString& d3fendId,
                            const QString& d3fendName, DefendTactic tactic,
                            const QString& description, const QStringList& engines);
    bool removeCustomMapping(const QString& attackTechnique, const QString& d3fendId);

    int  loadFromJSONLD(const QString& path);
    bool exportCoverageJSON(const QString& path, const QStringList& techniques) const;
    bool exportCoverageHTML(const QString& path, const QStringList& techniques) const;
    bool exportFullMapping(const QString& path) const;

    QString d3fendTacticToString(DefendTactic t) const;
    DefendTactic stringToTactic(const QString& s) const;

    QVariantMap stats() const;
    QVariantMap postExploitCoverage() const;

signals:
    void logMessage(const QString& level, const QString& msg);
    void coverageReportGenerated(const CoverageReport& report);
    void gapDetected(const QString& uncoveredTechnique);

private:
    void   loadDefaultMapping();
    bool   savePersistence();
    bool   loadPersistence();
    QString tacticForD3fendId(const QString& d3fendId) const;
    void   recordCustomization(const QString& action, const QString& details);

    bool m_running = false;
    QString m_persistencePath = "/var/lib/sentinel/d3fend_mappings.json";
    QString m_knowledgeGraphPath;

    FirewallEngine*    m_fw = nullptr;
    ForensicTimeline*  m_timeline = nullptr;
    PostExploitLogger* m_postExploit = nullptr;

    mutable QMutex m_mutex;
    QHash<QString, QList<D3FENDCountermeasure>> m_attackToD3fend;
    QHash<QString, DefendTechnique>             m_d3fendById;
    QHash<DefendTactic, QStringList>            m_d3fendByTactic;
    QHash<QString, QStringList>                 m_engineToD3fend;
    qint64 m_reportsGenerated = 0;
    qint64 m_customMappingsAdded = 0;
    qint64 m_lookupsPerformed = 0;
};
