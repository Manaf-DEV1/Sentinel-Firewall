#pragma once
#include <functional>
#include <QObject>
#include <QNetworkAccessManager>
#include <QQueue>
#include <QHash>
#include <QMutex>
#include <QTimer>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QDateTime>
#include <QVariantMap>

struct OllamaTeachingExample {
    QString agentRole;
    QString systemPrompt;
    QString userPrompt;
    QString claudeResponse;
    QString reasoning;
    QString outcome;
    double  confidence = 0.0;
    QDateTime timestamp;
    QVariantMap metadata;
};

struct OllamaQuery {
    QString queryId;
    QString agentRole;
    QString systemPrompt;
    QString userPrompt;
    qint64 timestamp = 0;
};

struct OllamaResponse {
    QString queryId;
    QString text;
    bool    success = false;
    qint64  latencyMs = 0;
    double  confidence = 0.0;
    bool    fromCache = false;
};

class OllamaBridge : public QObject {
    Q_OBJECT
public:
    explicit OllamaBridge(QObject* parent = nullptr);
    ~OllamaBridge();

    void setEndpoint(const QString& url);
    void setModel(const QString& model);
    void setTeachingEnabled(bool enabled);
    void setTeachingDataPath(const QString& path);

    void start();
    void stop();
    bool isHealthy() const;
    QString endpoint() const { return m_endpoint; }   // for a worker-thread-safe sync arbiter call
    QString model() const    { return m_model; }

    void recordTeachingExample(const OllamaTeachingExample& ex);
    void queryLLM(const OllamaQuery& q, std::function<void(OllamaResponse)> cb);
    int  cachedDecisionsCount() const;
    int  teachingExamplesCount() const;

    QVariantMap stats() const;
    QString    pairedAgentFor(const QString& claudeAgent) const;

signals:
    void logMessage(const QString& level, const QString& msg);
    void llmStudentLearned(const QString& agentRole, int totalExamples);
    void llmHealthChanged(bool healthy);

private slots:
    void onHealthCheck();
    void onTeachingFlush();

private:
    void   doQuery(const OllamaQuery& q, std::function<void(OllamaResponse)> cb);
    void   appendTeachingFile(const OllamaTeachingExample& ex);
    QString cacheKey(const QString& agent, const QString& prompt) const;
    QString lookupCache(const QString& key) const;
    void   storeCache(const QString& key, const QString& response);

    QString               m_endpoint = "http://127.0.0.1:11434";
    QString               m_model    = "llama3.1:70b";
    QString               m_teachingPath = "/var/lib/sentinel/ollama_teaching.jsonl";
    bool                  m_teachingEnabled = true;
    bool                  m_healthy = false;
    bool                  m_running = false;

    QNetworkAccessManager* m_nam = nullptr;
    QTimer*                m_healthTimer = nullptr;
    QTimer*                m_teachingFlushTimer = nullptr;

    mutable QMutex         m_cacheMutex;
    QHash<QString, QString> m_cache;
    QQueue<OllamaTeachingExample> m_pendingTeaching;
    int                    m_teachingCount = 0;
    int                    m_cacheHits = 0;
    int                    m_cacheMisses = 0;
};
