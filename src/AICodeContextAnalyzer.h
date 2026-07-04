#pragma once
#include <QObject>
#include <QString>
#include <QStringList>
#include <QHash>
#include <QMutex>
#include <QDateTime>
#include <QVariantMap>
#include <QList>

struct AnalysisReport;
class IDAEngine;
class DecompilerEngine;
class PostExploitLogger;
class OllamaBridge;

struct AIPresenceSignals {
    QStringList aiLibrariesImported;
    QStringList aiApiEndpointsCalled;
    QStringList aiPromptStrings;
    QStringList embeddedModelFormats;
    QStringList aiFrameworkSymbols;
    bool   hasONNXModel = false;
    bool   hasTFLiteModel = false;
    bool   hasGGUFModel = false;
    bool   hasPyTorchModel = false;
    bool   hasSafetensorsModel = false;
    bool   callsClaudeAPI = false;
    bool   callsOpenAIAPI = false;
    bool   callsGeminiAPI = false;
    bool   callsOllamaLocal = false;
    bool   callsHuggingFace = false;
    bool   hasMatrixMultiplyHeavy = false;
    double aiPresenceScore = 0.0;
};

struct MalwareContextSignals {
    QStringList processInjectionAPIs;
    QStringList persistenceLocations;
    QStringList antiAnalysisIndicators;
    QStringList networkExfilPatterns;
    QStringList lolbinUsage;
    QStringList suspiciousChildProcesses;
    bool   hasProcessInjection = false;
    bool   hasPersistenceAttempt = false;
    bool   hasAntiAnalysis = false;
    bool   hasPackedHighEntropy = false;
    bool   hasMemoryProtectionAbuse = false;
    bool   hasNetworkExfil = false;
    bool   hasLOLBin = false;
    bool   isUnsigned = false;
    bool   hasC2Beacon = false;
    bool   hasShellcodeAllocation = false;
    double malwareContextScore = 0.0;
};

struct AICodeContextVerdict {
    QString reportId;
    QString sha256;
    AIPresenceSignals     aiSignals;
    MalwareContextSignals malwareSignals;
    double  combinedSuspicion = 0.0;
    bool    isLikelyAIUsingMalware = false;
    bool    isLikelyLegitimateAI = false;
    QString classification;
    QString humanReasoning;
    QStringList specificRedFlags;
    QString recommendedAction;
    QString mitreTechnique;
    qint64  analysisTimeMs = 0;
    QDateTime analyzedAt;
};

class AICodeContextAnalyzer : public QObject {
    Q_OBJECT
public:
    explicit AICodeContextAnalyzer(QObject* parent = nullptr);
    ~AICodeContextAnalyzer();

    void setIDAEngine(IDAEngine* ida);
    void setDecompilerEngine(DecompilerEngine* dec);
    void setPostExploitLogger(PostExploitLogger* pe);
    void setOllamaBridge(OllamaBridge* o);
    void setSuspicionBlockThreshold(double t);

    void start();
    void stop();
    bool isRunning() const;

    AICodeContextVerdict analyzeReport(const AnalysisReport& r);

    int  totalAnalyzed() const;
    int  legitimateAIDetected() const;
    int  aiUsingMalwareCount() const;
    QList<AICodeContextVerdict> recentVerdicts(int limit = 50) const;

    QVariantMap stats() const;

signals:
    void logMessage(const QString& level, const QString& msg);
    void newVerdict(const AICodeContextVerdict& v);
    void aiUsingMalwareDetected(const AICodeContextVerdict& v);

private:
    AIPresenceSignals     scoreAIPresence(const AnalysisReport& r) const;
    MalwareContextSignals scoreMalwareContext(const AnalysisReport& r) const;
    void  buildHumanReasoning(AICodeContextVerdict& v) const;
    void  reportToPostExploit(const AICodeContextVerdict& v, const AnalysisReport& r);

    bool   m_running = false;
    double m_blockThreshold = 0.55;
    IDAEngine*         m_ida = nullptr;
    DecompilerEngine*  m_decompiler = nullptr;
    PostExploitLogger* m_postExploit = nullptr;
    OllamaBridge*      m_ollama = nullptr;

    mutable QMutex m_mutex;
    qint64 m_totalAnalyzed = 0;
    qint64 m_legitimateAI = 0;
    qint64 m_aiUsingMalware = 0;
    QList<AICodeContextVerdict> m_history;
};
