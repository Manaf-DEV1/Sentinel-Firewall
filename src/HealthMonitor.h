#pragma once
#include <QObject>
#include <QString>
#include <QStringList>
#include <QHash>
#include <QMutex>
#include <QTimer>
#include <QDateTime>
#include <QVariantMap>
#include <QList>

class FirewallEngine;

enum class EngineHealth { UNKNOWN, GREEN, YELLOW, RED };

struct EngineHealthRecord {
    QString  engineName;
    EngineHealth status = EngineHealth::UNKNOWN;
    QString  reason;
    bool     running = false;
    QVariantMap stats;
    qint64   lastCheckMs = 0;
    int      consecutiveFailures = 0;
    QDateTime lastCheck;
    QDateTime lastGreen;
};

struct SystemHealthSummary {
    int totalEngines = 0;
    int greenCount = 0;
    int yellowCount = 0;
    int redCount = 0;
    int unknownCount = 0;
    bool allSystemsGreen = false;
    QString overallStatus;
    QStringList degradedEngines;
    QDateTime computedAt;
};

class HealthMonitor : public QObject {
    Q_OBJECT
public:
    explicit HealthMonitor(QObject* parent = nullptr);
    ~HealthMonitor();

    void setFirewallEngine(FirewallEngine* fw);
    void setCheckIntervalSec(int sec);

    void start();
    void stop();
    bool isRunning() const;

    void runFullSelfTest();
    EngineHealthRecord engineHealth(const QString& engineName) const;
    QList<EngineHealthRecord> allEngineHealth() const;
    SystemHealthSummary       summary() const;

    QVariantMap stats() const;

signals:
    void logMessage(const QString& level, const QString& msg);
    void engineDegraded(const QString& engineName, const QString& reason);
    void engineRecovered(const QString& engineName);
    void systemHealthChanged(const SystemHealthSummary& s);

private slots:
    void onCheckTimer();

private:
    void   checkEngine(const QString& name, bool running, const QVariantMap& stats);
    EngineHealth computeHealthFromStats(const QString& name, bool running, const QVariantMap& stats, QString& reasonOut);
    void   recomputeSummary();

    bool m_running = false;
    int  m_intervalSec = 30;
    FirewallEngine* m_fw = nullptr;
    QTimer* m_timer = nullptr;
    // Recursive so a re-entrant lock by the same thread can't hard-freeze the
    // event loop (a non-recursive double-lock here previously deadlocked the
    // main thread and made the API stop accepting connections).
    mutable QRecursiveMutex m_mutex;
    QHash<QString, EngineHealthRecord> m_records;
    SystemHealthSummary m_summary;
};
