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
#include <functional>

struct PlaybookStep {
    QString  action;    
    QVariantMap params;
    int      delayMs = 0;
    bool     required = true;
};

struct Playbook {
    QString  name;
    QString  description;
    QString  triggerCondition;
    int      severity = 3;
    QList<PlaybookStep> steps;
    bool     enabled = true;
    qint64   runCount = 0;
    QDateTime lastRun;
};

struct PlaybookExecution {
    QString   executionId;
    QString   playbookName;
    QDateTime startTime;
    QDateTime endTime;
    QVariantMap context;
    QStringList completedSteps;
    QStringList errors;
    bool      success = false;
};

class SOAREngine : public QObject {
    Q_OBJECT
public:
    explicit SOAREngine(QObject* parent = nullptr);

    void triggerPlaybook(const QString& name, const QVariantMap& context = {});
    void addPlaybook(const Playbook& pb);
    bool loadPlaybooksFromFile(const QString& path);
    void savePlaybooksToFile(const QString& path) const;

    QList<Playbook>          allPlaybooks() const;
    QList<PlaybookExecution> recentExecutions(int max = 50) const;
    QVariantMap              statistics() const;

    using ActionHandler = std::function<void(const QString& action, const QVariantMap& params, const QVariantMap& context)>;
    void registerActionHandler(const QString& action, ActionHandler handler);

signals:
    void playbookStarted(const QString& name, const QString& execId);
    void playbookCompleted(const PlaybookExecution& exec);
    void playbookFailed(const QString& name, const QString& error);
    void actionExecuted(const QString& action, const QVariantMap& result);
    void logMessage(const QString& level, const QString& msg);

private:
    void loadBuiltinPlaybooks();
    void executePlaybook(Playbook& pb, const QVariantMap& ctx);
    void executeStep(const PlaybookStep& step, const QVariantMap& ctx,
                     PlaybookExecution& exec);

    mutable QMutex               m_mutex;
    QMap<QString, Playbook>      m_playbooks;
    QList<PlaybookExecution>     m_executions;
    QMap<QString, ActionHandler> m_handlers;

    qint64  m_totalRuns    = 0;
    qint64  m_totalSuccess = 0;
    static constexpr int MAX_EXEC_HISTORY = 500;
};
