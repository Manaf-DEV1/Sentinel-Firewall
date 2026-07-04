#include "OllamaBridge.h"
#include <functional>
#include <QNetworkRequest>
#include <QJsonValue>
#include <QNetworkReply>
#include <QCryptographicHash>
#include <QMutexLocker>

OllamaBridge::OllamaBridge(QObject* parent) : QObject(parent)
{
    m_nam = new QNetworkAccessManager(this);
    m_healthTimer = new QTimer(this);
    m_teachingFlushTimer = new QTimer(this);
    connect(m_healthTimer, &QTimer::timeout, this, &OllamaBridge::onHealthCheck);
    connect(m_teachingFlushTimer, &QTimer::timeout, this, &OllamaBridge::onTeachingFlush);
}

OllamaBridge::~OllamaBridge() { stop(); }

void OllamaBridge::setEndpoint(const QString& url) { m_endpoint = url; }
void OllamaBridge::setModel(const QString& model) { m_model = model; }
void OllamaBridge::setTeachingEnabled(bool e) { m_teachingEnabled = e; }
void OllamaBridge::setTeachingDataPath(const QString& path) { m_teachingPath = path; }

void OllamaBridge::start()
{
    if (m_running) return;
    m_running = true;
    emit logMessage("INFO", QString("[Ollama] Starting bridge — endpoint=%1 model=%2")
        .arg(m_endpoint, m_model));
    onHealthCheck();
    m_healthTimer->start(30 * 1000);
    m_teachingFlushTimer->start(60 * 1000);

    QFile f(m_teachingPath);
    if (f.exists() && f.open(QFile::ReadOnly)) {
        int c = 0;
        while (!f.atEnd()) {
            f.readLine();
            c++;
        }
        f.close();
        m_teachingCount = c;
        emit logMessage("INFO", QString("[Ollama] Loaded %1 historical teaching examples").arg(c));
    }
}

void OllamaBridge::stop()
{
    if (!m_running) return;
    m_running = false;
    m_healthTimer->stop();
    m_teachingFlushTimer->stop();
    onTeachingFlush();
}

bool OllamaBridge::isHealthy() const { return m_healthy; }

void OllamaBridge::onHealthCheck()
{
    QNetworkRequest req{QUrl(m_endpoint + "/api/tags")};
    QNetworkReply* reply = m_nam->get(req);
    connect(reply, &QNetworkReply::finished, this, [this, reply]() {
        bool prev = m_healthy;
        m_healthy = (reply->error() == QNetworkReply::NoError);
        if (m_healthy != prev) {
            emit llmHealthChanged(m_healthy);
            emit logMessage(m_healthy ? "INFO" : "WARN",
                QString("[Ollama] Health: %1").arg(m_healthy ? "online" : "offline"));
        }
        reply->deleteLater();
    });
}

void OllamaBridge::recordTeachingExample(const OllamaTeachingExample& ex)
{
    if (!m_teachingEnabled) return;
    QMutexLocker lk(&m_cacheMutex);
    m_pendingTeaching.enqueue(ex);
    m_teachingCount++;

    QString key = cacheKey(ex.agentRole, ex.userPrompt);
    storeCache(key, ex.claudeResponse);

    if (m_pendingTeaching.size() >= 10) {
        lk.unlock();
        onTeachingFlush();
    }
    emit llmStudentLearned(ex.agentRole, m_teachingCount);
}

void OllamaBridge::onTeachingFlush()
{
    QMutexLocker lk(&m_cacheMutex);
    if (m_pendingTeaching.isEmpty()) return;

    QFile f(m_teachingPath);
    if (!f.open(QFile::Append | QFile::Text)) {
        emit logMessage("WARN", "[Ollama] Cannot write teaching file: " + m_teachingPath);
        return;
    }

    int written = 0;
    while (!m_pendingTeaching.isEmpty()) {
        OllamaTeachingExample ex = m_pendingTeaching.dequeue();
        QJsonObject o;
        o["agent_role"]   = ex.agentRole;
        o["system"]       = ex.systemPrompt;
        o["user"]         = ex.userPrompt;
        o["assistant"]    = ex.claudeResponse;
        o["reasoning"]    = ex.reasoning;
        o["outcome"]      = ex.outcome;
        o["confidence"]   = ex.confidence;
        o["timestamp"]    = ex.timestamp.toString(Qt::ISODate);
        QJsonObject meta;
        for (auto it = ex.metadata.constBegin(); it != ex.metadata.constEnd(); ++it)
            meta[it.key()] = QJsonValue::fromVariant(it.value());
        o["metadata"]     = meta;

        f.write(QJsonDocument(o).toJson(QJsonDocument::Compact) + "\n");
        written++;
    }
    f.close();
    if (written) emit logMessage("INFO", QString("[Ollama] Flushed %1 teaching examples → %2")
        .arg(written).arg(m_teachingPath));
}

void OllamaBridge::queryLLM(const OllamaQuery& q, std::function<void(OllamaResponse)> cb)
{
    QString key = cacheKey(q.agentRole, q.userPrompt);
    QString cached = lookupCache(key);
    if (!cached.isEmpty()) {
        OllamaResponse r;
        r.queryId    = q.queryId;
        r.text       = cached;
        r.success    = true;
        r.latencyMs  = 0;
        r.confidence = 0.85;
        r.fromCache  = true;
        m_cacheHits++;
        cb(r);
        return;
    }
    m_cacheMisses++;
    if (!m_healthy) {
        OllamaResponse r;
        r.queryId = q.queryId;
        r.success = false;
        cb(r);
        return;
    }
    doQuery(q, cb);
}

void OllamaBridge::doQuery(const OllamaQuery& q, std::function<void(OllamaResponse)> cb)
{
    QNetworkRequest req{QUrl(m_endpoint + "/api/chat")};
    req.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");
    QJsonObject body;
    body["model"]  = m_model;
    body["stream"] = false;
    QJsonArray msgs;
    msgs.append(QJsonObject{{"role", "system"}, {"content", q.systemPrompt}});
    msgs.append(QJsonObject{{"role", "user"},   {"content", q.userPrompt}});
    body["messages"] = msgs;
    QJsonObject opts;
    opts["temperature"] = 0.1;
    opts["num_ctx"]     = 8192;
    body["options"] = opts;

    qint64 t0 = QDateTime::currentMSecsSinceEpoch();
    QNetworkReply* reply = m_nam->post(req, QJsonDocument(body).toJson(QJsonDocument::Compact));
    connect(reply, &QNetworkReply::finished, this, [this, reply, q, cb, t0]() {
        OllamaResponse r;
        r.queryId   = q.queryId;
        r.latencyMs = QDateTime::currentMSecsSinceEpoch() - t0;
        if (reply->error() == QNetworkReply::NoError) {
            QJsonDocument doc = QJsonDocument::fromJson(reply->readAll());
            r.text = doc["message"]["content"].toString();
            r.success = !r.text.isEmpty();
            r.confidence = 0.7;
        }
        reply->deleteLater();
        cb(r);
    });
}

int OllamaBridge::cachedDecisionsCount() const
{
    QMutexLocker lk(&m_cacheMutex);
    return m_cache.size();
}

int OllamaBridge::teachingExamplesCount() const { return m_teachingCount; }

QVariantMap OllamaBridge::stats() const
{
    QMutexLocker lk(&m_cacheMutex);
    QVariantMap m;
    m["healthy"]            = m_healthy;
    m["endpoint"]           = m_endpoint;
    m["model"]              = m_model;
    m["teaching_count"]     = m_teachingCount;
    m["cache_size"]         = m_cache.size();
    m["cache_hits"]         = m_cacheHits;
    m["cache_misses"]       = m_cacheMisses;
    m["pending_teaching"]   = m_pendingTeaching.size();
    return m;
}

QString OllamaBridge::pairedAgentFor(const QString& claudeAgent) const
{
    QMap<QString, QString> pairing = {
        {"manager",        "ollama-manager-student"},
        {"vulnerability",  "ollama-vuln-student"},
        {"anomaly",        "ollama-anomaly-student"},
        {"malware",        "ollama-malware-student"},
        {"triage",         "ollama-triage-student"},
        {"monitor",        "ollama-monitor-student"},
        {"redteam",        "ollama-redteam-student"},
        {"pentester",      "ollama-pentester-student"},
    };
    return pairing.value(claudeAgent.toLower(), "ollama-generic-student");
}

QString OllamaBridge::cacheKey(const QString& agent, const QString& prompt) const
{
    QByteArray h = QCryptographicHash::hash((agent + "|" + prompt).toUtf8(),
                                            QCryptographicHash::Sha256);
    return h.toHex().left(32);
}

QString OllamaBridge::lookupCache(const QString& key) const
{
    QMutexLocker lk(&m_cacheMutex);
    return m_cache.value(key);
}

void OllamaBridge::storeCache(const QString& key, const QString& response)
{
    if (m_cache.size() > 5000) {
        auto it = m_cache.begin();
        for (int i = 0; i < 1000 && it != m_cache.end(); ++i)
            it = m_cache.erase(it);
    }
    m_cache.insert(key, response);
}
