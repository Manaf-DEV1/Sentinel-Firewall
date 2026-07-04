#pragma once
#include <QObject>
#include <QString>
#include <QStringList>
#include <QHash>
#include <QMutex>
#include <QDateTime>
#include <QVariantMap>
#include <QList>

struct SigmaRule {
    QString id;
    QString title;
    QString description;
    QString author;
    QString level;
    QStringList tags;
    QString logsource;
    QString detectionYaml;
    QStringList mitreAttack;
    QString status;
};

struct SigmaHit {
    QString ruleId;
    QString ruleTitle;
    QString severity;
    QString matchedField;
    QString matchedValue;
    QString sourceLog;
    QHash<QString, QString> context;
    QDateTime detectedAt;
};

class ForensicTimeline;

class SigmaHunter : public QObject {
    Q_OBJECT
public:
    explicit SigmaHunter(QObject* parent = nullptr);
    ~SigmaHunter();

    void start();
    void stop();
    bool isRunning() const;

    void setForensicTimeline(ForensicTimeline* t);
    void setRulesDirectory(const QString& path);

    int  loadRulesFromDirectory();
    void loadDefaultRuleset();

    QList<SigmaHit> hunt(const QHash<QString, QString>& event);
    QList<SigmaHit> huntInLogFile(const QString& path, int maxLines = 10000);
    QList<SigmaRule> rules() const;
    QList<SigmaHit>  recentHits(int limit = 100) const;

    QVariantMap stats() const;

signals:
    void logMessage(const QString& level, const QString& msg);
    void newHit(const SigmaHit& h);

private:
    bool   matchSimpleSelection(const QString& detectionYaml, const QHash<QString, QString>& event,
                                 SigmaHit& hit) const;

    bool m_running = false;
    QString m_rulesDir = "/var/lib/sentinel/sigma_rules";
    ForensicTimeline* m_timeline = nullptr;
    mutable QMutex m_mutex;
    QHash<QString, SigmaRule> m_rules;
    QList<SigmaHit> m_hits;
};
