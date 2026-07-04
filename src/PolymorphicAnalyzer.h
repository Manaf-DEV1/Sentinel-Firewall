#pragma once
#include <QObject>
#include <QString>
#include <QStringList>
#include <QDateTime>
#include <QMutex>
#include <QHash>
#include <QList>
#include <QVariantMap>
#include <QNetworkAccessManager>
#include "IDAEngine.h"

struct SandboxBehavior;

struct PolymorphicVerdict {
    QString  reportId;
    QString  sha256;
    QString  family;
    QString  variant;
    QString  packerEngine;
    QString  cryptoFamily;
    double   maliciousScore = 0.0;
    double   confidence = 0.0;
    bool     isMalicious = false;
    bool     isPolymorphic = false;
    bool     isMetamorphic = false;
    bool     isPacked = false;
    bool     isFileless = false;
    bool     isLOLBin = false;
    bool     isBYOVD = false;
    bool     isAIGenerated = false;
    QStringList mitreTactics;
    QStringList mitreTechniques;
    QStringList iocsDerived;
    QStringList yaraRulesGenerated;
    QString  decryptorReasoning;
    QString  reverseEngineeringSteps;
    QString  recommendedAction;
    QString  blockReason;
    bool     wasOllamaOnly = false;
    QString  modelUsed;
    qint64   analysisTimeMs = 0;
    QDateTime analyzedAt;
};

class OllamaBridge;
class FirewallEngine;
class PostExploitLogger;

class PolymorphicAnalyzer : public QObject {
    Q_OBJECT
public:
    explicit PolymorphicAnalyzer(QObject* parent = nullptr);
    ~PolymorphicAnalyzer();

    void setAnthropicKey(const QString& key);
    void setModel(const QString& model);
    void setOllamaBridge(OllamaBridge* o);
    void setIDAEngine(IDAEngine* ida);
    void setFirewallEngine(FirewallEngine* fw);
    void setPostExploitLogger(PostExploitLogger* pe);
    void setOllamaOnlyMode(bool ollamaOnly);
    void setOllamaConfidenceThreshold(double t);
    void setMaliciousScoreBlockThreshold(double t);

    void start();
    void stop();
    bool isRunning() const;

    PolymorphicVerdict analyze(const AnalysisReport& report,
                                const SandboxBehavior* behavior = nullptr);

    int  totalAnalyzed() const;
    int  totalMaliciousFound() const;
    int  totalOllamaOnly() const;
    QList<PolymorphicVerdict> recentVerdicts(int limit = 50) const;

    QVariantMap stats() const;

signals:
    void logMessage(const QString& level, const QString& msg);
    void newVerdict(const PolymorphicVerdict& v);
    void maliciousDetected(const PolymorphicVerdict& v);

private:
    PolymorphicVerdict queryClaude(const AnalysisReport& r, const SandboxBehavior* b);
    PolymorphicVerdict queryOllama(const AnalysisReport& r, const SandboxBehavior* b);
    PolymorphicVerdict heuristicVerdict(const AnalysisReport& r, const SandboxBehavior* b);
    QString buildAnalysisPrompt(const AnalysisReport& r, const SandboxBehavior* b) const;
    QString buildSystemPrompt() const;
    PolymorphicVerdict parseVerdictJson(const QString& text, const QString& reportId, const QString& sha256, const QString& modelUsed) const;
    void teachOllama(const AnalysisReport& r, const SandboxBehavior* b, const PolymorphicVerdict& v);
    void enforceVerdict(const PolymorphicVerdict& v, const AnalysisReport& r);

    bool    m_running = false;
    bool    m_ollamaOnly = false;
    double  m_ollamaConfThreshold = 0.85;
    double  m_blockThreshold = 0.50;
    QString m_apiKey;
    QString m_model = "claude-opus-4-8";
    OllamaBridge*       m_ollama = nullptr;
    IDAEngine*          m_ida = nullptr;
    FirewallEngine*     m_engine = nullptr;
    PostExploitLogger*  m_postExploit = nullptr;
    QNetworkAccessManager* m_nam = nullptr;

    mutable QMutex m_mutex;
    qint64 m_totalAnalyzed = 0;
    qint64 m_totalMalicious = 0;
    qint64 m_totalOllamaOnly = 0;
    QList<PolymorphicVerdict> m_history;
};
