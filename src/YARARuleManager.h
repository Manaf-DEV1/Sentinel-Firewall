#pragma once
#include <QObject>
#include <QString>
#include <QStringList>
#include <QHash>
#include <QMutex>
#include <QDateTime>
#include <QVariantMap>
#include <QList>

struct YARARule {
    QString id;
    QString ruleName;
    QString ruleText;
    QString sourceEngine;
    QString family;
    QStringList tags;
    int truePositives = 0;
    int falsePositives = 0;
    bool   validated = false;
    bool   deployed = false;
    bool   blocklisted = false;
    QString validationNotes;
    QDateTime createdAt;
    QDateTime validatedAt;
};

class YARARuleManager : public QObject {
    Q_OBJECT
public:
    explicit YARARuleManager(QObject* parent = nullptr);
    ~YARARuleManager();

    void start();
    void stop();
    bool isRunning() const;

    void setBenignCorpusPath(const QString& path);
    void setMalwareCorpusPath(const QString& path);
    void setDeployTargetPath(const QString& path);

    bool isYaraAvailable() const;

    QString submitRule(const QString& ruleText, const QString& sourceEngine,
                       const QString& family, const QStringList& tags = {});
    bool   validateRule(const QString& id);
    bool   deployRule(const QString& id);
    bool   blocklistRule(const QString& id, const QString& reason);

    QList<YARARule> allRules() const;
    QList<YARARule> deployedRules() const;
    QList<YARARule> failedRules() const;

    QVariantMap stats() const;

signals:
    void logMessage(const QString& level, const QString& msg);
    void ruleValidated(const YARARule& r);
    void ruleDeployed(const YARARule& r);
    void ruleRejected(const YARARule& r);

private:
    bool   probeYara();
    int    scanCorpus(const QString& corpusPath, const QString& tmpRulePath, int maxFiles = 200);

    bool m_running = false;
    bool m_yaraOk = false;
    QString m_benignCorpus = "/var/lib/sentinel/yara/benign";
    QString m_malwareCorpus = "/var/lib/sentinel/yara/malware";
    QString m_deployTarget = "/var/lib/suricata/rules/sentinel_yara.rules";
    mutable QMutex m_mutex;
    QHash<QString, YARARule> m_rules;
};
