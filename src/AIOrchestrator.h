// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#pragma once

#include <QObject>
#include <QThread>
#include <QTimer>
#include "AIAgentPrivileges.h"
#include <QMutex>
#include <QQueue>
#include <QHash>
#include <QVariantMap>
#include <QVariantList>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QJsonObject>
#include <QJsonArray>
#include <functional>

enum class AIAgent {
    CLAUDE_MANAGER,    // orchestrator/commander role
    VULN_AGENT,        // vulnerability research role
    ANOMALY_AGENT,     // network anomaly detection role
    MALWARE_AGENT,     // malware behavioral analysis role
    TRIAGE_AGENT,      // real-time log triage role
    CLAUDE_HAIKU,      // lightweight monitor role
    // NOTE: every agent is backed by Claude (api.anthropic.com) with a
    // role-specific system prompt. The names describe ROLES, not models.
};

enum class AITaskType {
    THREAT_ANALYSIS,          
    VULNERABILITY_LOOKUP,     
    ANOMALY_INVESTIGATION,    
    MALWARE_ANALYSIS,         
    LOG_TRIAGE,               
    RULE_RECOMMENDATION,      
    INCIDENT_RESPONSE,        
    DEVICE_RISK_ASSESSMENT,   
    CONTINUOUS_MONITOR,       
    FIREWALL_UPGRADE,         
    WINDOWS_THREAT_SCAN,      
    VPN_TOR_INVESTIGATION,    
    INTEL_SYNTHESIS,          
};

struct AITask {
    QString       taskId;
    AITaskType    type;
    AIAgent       assignedTo;
    QVariantMap   context;        
    QString       systemPrompt;
    QString       userPrompt;
    int           priority = 5;   
    QDateTime     createdAt;
    QDateTime     deadline;
};

struct AIResult {
    QString     taskId;
    AIAgent     agent;
    QString     response;
    QVariantMap structuredData;   
    bool        success     = false;
    double      confidence  = 0.0;
    QStringList actions;          
    QStringList blockIPs;         
    QStringList rulesToAdd;       
    int         threatLevel = 0;  
    qint64      latencyMs   = 0;
};

// Final-arbiter verdict for the inline download pipeline. Returned by
// analyzeMalwareSampleSync — a BLOCKING Claude call meant to run on a worker
// thread as the LAST step of file analysis (after disassembly, decompile,
// imports, anti-analysis and sandbox behaviour have been gathered).
struct AIMalwareVerdict {
    bool    reachedAI   = false;   // did Claude actually answer? false ⇒ fail-closed
    bool    isMalicious = false;
    int     threatLevel = 0;       // 0–10
    double  confidence  = 0.0;     // 0.0–1.0
    QString family;
    QString recommendedAction;     // BLOCK | ALLOW | MONITOR
    QString reasoning;
    qint64  latencyMs   = 0;
    QString source;                // "claude" | "ollama" | "cache" (empty ⇒ fail-closed)
};

struct KnowledgeEntry {
    QString     id;
    QString     category;     
    QString     content;      
    QStringList tags;
    QVariantMap metadata;
    QDateTime   timestamp;
    int         useCount = 0;
    double      effectiveness = 0.0;  
};

class AIOrchestrator : public QObject {
    Q_OBJECT
public:
    explicit AIOrchestrator(QObject* parent = nullptr);
    ~AIOrchestrator();

    void start();
    void stop();
    bool isRunning() const { return m_running; }

    // Locked: the key can now be changed at runtime (from the GUI via the API
    // thread) while analysis threads read it under the same mutex — avoid a data
    // race on the QString.
    void setAnthropicKey(const QString& key)   { QMutexLocker lk(&m_mutex); m_anthropicKey = key; }

    void setOllamaBridge(class OllamaBridge* o) { m_ollamaBridge = o; }

    // ── Teacher→student training corpus ──
    // Every arbiter verdict Claude produces is appended as one JSONL record to
    // this path (features + teacher verdict). This is the dataset used to later
    // distill a LOCAL model (Ollama) that can take over the easy cases.
    // See docs/CLAUDE_TO_OLLAMA_TRAINING.md. Stores FEATURES ONLY — never raw
    // sample bytes — so the corpus is safe to keep and ship.
    void setTrainingCorpusPath(const QString& p) { m_trainingCorpusPath = p; }
    void setTrainingCorpusEnabled(bool on)       { m_corpusEnabled = on; }

    // NOTE: all agents use the single Anthropic key (setAnthropicKey above).
    // The old per-model key setters (OpenAI/Gemini/Mistral/DeepSeek) were
    // removed — every agent is Claude with a role-specific prompt.

    void analyzeThreat(const QVariantMap& threatEvent);
    void analyzeDevice(const QVariantMap& deviceInfo);
    void analyzeLogBatch(const QVariantList& logs);
    void analyzeVulnerability(const QString& cveId, const QVariantMap& details);
    void analyzeVPNTorUser(const QString& ip, const QVariantMap& detection);
    void analyzeMalwareSample(const QVariantMap& fileInfo, const QByteArray& sampleBytes);

    // FINAL ARBITER (synchronous, blocking, fail-closed). Hands Claude the full
    // static + behavioural picture and waits (up to timeoutMs) for a verdict.
    // MUST be called from a worker thread, never the main event loop — it runs a
    // local QEventLoop with its own QNetworkAccessManager. On no-key / network
    // error / timeout it returns reachedAI=false so the caller can fail closed
    // (hold the file). This is the "Claude is the last word" step of the
    // download pipeline.
    AIMalwareVerdict analyzeMalwareSampleSync(const QVariantMap& fileInfo,
                                              const QByteArray& sampleBytes,
                                              int timeoutMs = 25000);

    void analyzeWindowsDevice(const QVariantMap& wmiData);

    QString submitTask(const AITask& task);

    void  storeKnowledge(const KnowledgeEntry& entry);
    QList<KnowledgeEntry> queryKnowledge(const QString& query, int limit = 10) const;
    void  exportKnowledgeBase(const QString& path) const;
    void  importKnowledgeBase(const QString& path);
    int   knowledgeCount() const;

    void claudeIssueDirective(const QString& directive);  
    void claudeBlockIP(const QString& ip, const QString& reason);
    void claudeAddRule(const QVariantMap& rule);
    void claudeIsolateDevice(const QString& deviceIP);
    void claudeTriggerPlaybook(const QString& playbookName, const QVariantMap& ctx);
    void claudePatchConfig(const QString& configKey, const QVariantMap& newValue);

    QVariantMap statistics() const;
    QVariantList recentResults(int max = 50) const;
    QVariantList agentStatus() const;

    void setMonitorIntervalSec(int sec) { m_monitorIntervalSec = sec; }

    // ── Hardening / safety controls ──
    // Master kill switch for all autonomous AI ACTIONS (block/isolate/patch/etc).
    // When disabled, the orchestrator can still ANALYZE and log recommendations,
    // but will NOT execute any state-changing action. Analysis != action.
    void setAutonomousActionsEnabled(bool on) { m_actionsEnabled = on; }
    bool autonomousActionsEnabled() const     { return m_actionsEnabled; }
    // Max state-changing actions per minute (runaway protection).
    void setMaxActionsPerMinute(int n)        { m_maxActionsPerMin = qMax(1, n); }
    // Where the action audit log (JSONL) is written.
    void setAuditLogPath(const QString& p)    { m_auditLogPath = p; }
    // Returns recent audit entries for the API/GUI.
    QVariantList recentActions(int max = 100) const;

    // ── Agent privilege ladder ──
    // The path a (possibly subordinate) agent uses to PROPOSE an action. Enforces
    // the role grant table: if the actor's role doesn't cover the action's
    // required privilege, the action is refused UNLESS managerAuthorized is true
    // (i.e. the MANAGER agent signed off). No agent can raise its own grant.
    // Returns true if the action was permitted and dispatched.
    bool requestAction(AgentRole actor, const QString& actionType,
                       const QString& target, const QString& reason,
                       bool managerAuthorized = false);
    // Returns the org chart (roles, their privilege grants) for the API/GUI.
    QVariantList agentPrivilegeTable() const;

signals:
    
    void claudeDirective(const QString& directive, const QVariantMap& payload);
    void blockIPRequested(const QString& ip, const QString& reason, int severity);
    void ruleAddRequested(const QVariantMap& rule);
    void deviceIsolationRequested(const QString& deviceIP, const QString& reason);
    void playbookTriggered(const QString& name, const QVariantMap& ctx);
    void configPatchRequested(const QString& key, const QVariantMap& value);

    void taskCompleted(const AIResult& result);
    void threatAssessed(const QString& ip, int threatLevel, const QString& summary);
    void criticalThreatDetected(const QString& description, const QVariantMap& data);
    void vulnerabilityAlert(const QString& cveId, int cvss, const QString& mitigation);
    void aiStatusUpdate(AIAgent agent, const QString& status);

    void knowledgeAdded(const KnowledgeEntry& entry);

    void logMessage(const QString& level, const QString& msg);

private slots:
    void continuousMonitorCycle();
    void processTaskQueue();
    void onAgentResultReady(const AIResult& result);
    void claudeSynthesizeReports();

private:
    
    void callClaude(const AITask& task, std::function<void(AIResult)> callback);
    void callVulnAgent(const AITask& task, std::function<void(AIResult)> callback);
    void callAnomalyAgent(const AITask& task, std::function<void(AIResult)> callback);
    void callMalwareAgent(const AITask& task, std::function<void(AIResult)> callback);
    void callTriageAgent(const AITask& task, std::function<void(AIResult)> callback);
    void callClaudeHaiku(const AITask& task, std::function<void(AIResult)> callback);

    AIAgent routeTask(AITaskType type) const;

    QString buildSystemPrompt(AIAgent agent, AITaskType type) const;
    QString buildUserPrompt(AITaskType type, const QVariantMap& context) const;
    QString buildSynthesisPrompt(const QList<AIResult>& agentReports) const;

    void processAgentResult(const AIResult& result);
    void executeCriticalActions(const AIResult& result);
    QVariantMap parseStructuredResponse(const QString& json) const;

    // Arbiter back-ends (each fills v, returns true on a real verdict). Claude is the
    // teacher; Ollama is the local fallback so files aren't fail-closed when Claude is
    // absent/over-quota. Both build their own request + local event loop (worker-safe).
    bool claudeArbiter(const QString& apiKey, const QString& sys, const QString& userPrompt,
                       int timeoutMs, AIMalwareVerdict& v);
    bool ollamaArbiter(const QString& sys, const QString& userPrompt,
                       int timeoutMs, AIMalwareVerdict& v);
    // Content-addressed verdict cache (keyed by file sha256) — identical bytes ⇒ same
    // verdict, so we skip the LLM entirely on a hit. Bounded FIFO.
    AIMalwareVerdict cachedVerdict(const QString& sha256) const;
    void             cacheVerdict(const QString& sha256, const AIMalwareVerdict& v);

    QString buildKnowledgeContext(AITaskType type) const;
    void updateKnowledgeEffectiveness(const QString& entryId, bool effective);

    // Appends one JSONL training record (features + teacher verdict). No-op if
    // disabled. Never writes raw sample bytes.
    void logDecisionForTraining(const QVariantMap& fileInfo, const AIMalwareVerdict& v);

    bool m_running = false;
    int  m_monitorIntervalSec = 30;

    QString m_trainingCorpusPath = "/var/lib/sentinel/ai-corpus/decisions.jsonl";
    bool    m_corpusEnabled = true;

    mutable QMutex m_mutex;
    mutable QMutex m_kbMutex;

    QString m_anthropicKey;
    QString m_openaiKey;
    QString m_geminiKey;
    QString m_mistralKey;
    QString m_deepseekKey;

    class OllamaBridge* m_ollamaBridge = nullptr;

    // Verdict cache (m_mutex-guarded). FIFO eviction at the cap.
    QHash<QString, AIMalwareVerdict> m_verdictCache;
    QQueue<QString>                  m_verdictCacheOrder;
    mutable qint64                   m_verdictCacheHits = 0;
    static constexpr int             kVerdictCacheMax = 8192;

    QQueue<AITask>          m_taskQueue;
    QList<AIResult>         m_pendingReports;  
    QList<AIResult>         m_resultHistory;
    static constexpr int    MAX_HISTORY = 1000;

    QList<KnowledgeEntry>   m_knowledgeBase;
    static constexpr int    MAX_KNOWLEDGE = 50000;

    QMap<AIAgent, qint64>  m_agentCallCount;
    QMap<AIAgent, qint64>  m_agentSuccessCount;
    QMap<AIAgent, double>  m_agentAvgLatency;
    QMap<AIAgent, QString> m_agentLastStatus;

    QTimer* m_monitorTimer  = nullptr;
    QTimer* m_queueTimer    = nullptr;
    QTimer* m_synthTimer    = nullptr;

    QNetworkAccessManager* m_nam = nullptr;

    qint64 m_tasksSubmitted = 0;
    qint64 m_tasksCompleted = 0;
    qint64 m_criticalThreats = 0;
    qint64 m_autoActions = 0;

    // ── Hardening state ──
    bool         m_actionsEnabled = true;        // master kill switch for actions
    int          m_maxActionsPerMin = 20;        // runaway cap
    QString      m_auditLogPath = "/var/log/sentinel/ai-actions.jsonl";
    QList<qint64> m_actionTimestamps;            // sliding window for rate limit
    QVariantList m_recentActions;                // in-memory ring for API/GUI
    qint64       m_actionsBlocked = 0;           // count refused by guardrails

    // Records an attempted AI action to the audit log + in-memory ring, and
    // enforces the kill switch + rate limit + per-action safety checks.
    // Returns true if the action is ALLOWED to proceed, false if blocked.
    bool guardAction(const QString& actionType, const QString& target,
                     const QString& reason, QString* refusalOut = nullptr,
                     AgentRole actor = AgentRole::MANAGER,
                     bool managerAuthorized = false);
    void guardActionRefuseConfig(const QString& key);
};
