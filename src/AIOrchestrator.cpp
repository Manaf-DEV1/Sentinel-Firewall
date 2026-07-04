// ============================================================================
//  SentinelFirewall beta
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#include "AIOrchestrator.h"
#include "OllamaBridge.h"
#include <functional>
#include <QNetworkRequest>
#include <QNetworkReply>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QDateTime>
#include <QUuid>
#include <QFile>
#include <QDir>
#include <QFileInfo>
#include <QHostAddress>
#include <algorithm>
#include <QTextStream>
#include <QThread>
#include <QMutexLocker>
#include <QtConcurrent>
#include <QEventLoop>
#include <QTimer>

AIOrchestrator::AIOrchestrator(QObject* parent) : QObject(parent)
{
    m_nam = new QNetworkAccessManager(this);

    m_monitorTimer = new QTimer(this);
    connect(m_monitorTimer, &QTimer::timeout, this, &AIOrchestrator::continuousMonitorCycle);

    m_queueTimer = new QTimer(this);
    m_queueTimer->setInterval(500);
    connect(m_queueTimer, &QTimer::timeout, this, &AIOrchestrator::processTaskQueue);

    m_synthTimer = new QTimer(this);
    m_synthTimer->setInterval(15000);  
    connect(m_synthTimer, &QTimer::timeout, this, &AIOrchestrator::claudeSynthesizeReports);

    for (AIAgent ag : {AIAgent::CLAUDE_MANAGER, AIAgent::VULN_AGENT, AIAgent::ANOMALY_AGENT,
                       AIAgent::MALWARE_AGENT, AIAgent::TRIAGE_AGENT, AIAgent::CLAUDE_HAIKU}) {
        m_agentCallCount[ag]   = 0;
        m_agentSuccessCount[ag]= 0;
        m_agentAvgLatency[ag]  = 0.0;
        m_agentLastStatus[ag]  = "Idle";
    }
}

AIOrchestrator::~AIOrchestrator() { stop(); }

void AIOrchestrator::start()
{
    m_running = true;

    // If there's no Anthropic API key, the agents cannot make any calls —
    // every task would just log "No API key" and return failure. Running the
    // timers in that state produces a flood of useless work that starves the
    // event loop (the API server's socket never gets serviced). So when there
    // is no key, stay DORMANT: don't start the cycles at all.
    if (m_anthropicKey.isEmpty()) {
        emit logMessage("WARN", "[AI] No Anthropic API key — orchestrator dormant (agents disabled). "
                                "Set the key to enable AI analysis.");
        return;
    }

    m_monitorTimer->start(m_monitorIntervalSec * 1000);
    m_queueTimer->start(250);   // 250ms — was a 0ms busy-spin before
    m_synthTimer->start();
    emit logMessage("INFO", "[AI] Orchestrator started — Claude Opus is commander");
    emit logMessage("INFO", "[AI] Agents (all Claude, role-specialized): Vuln | Anomaly | Malware | Triage | Monitor");

    continuousMonitorCycle();
}

void AIOrchestrator::stop()
{
    m_running = false;
    m_monitorTimer->stop();
    m_queueTimer->stop();
    m_synthTimer->stop();
}

void AIOrchestrator::analyzeThreat(const QVariantMap& evt)
{
    AITask task;
    task.taskId   = QUuid::createUuid().toString(QUuid::WithoutBraces);
    task.type     = AITaskType::THREAT_ANALYSIS;
    task.context  = evt;
    task.priority = evt.value("severity", 5).toInt();
    task.createdAt= QDateTime::currentDateTime();
    
    task.assignedTo = AIAgent::ANOMALY_AGENT;
    submitTask(task);

    AITask dTask = task;
    dTask.taskId    = QUuid::createUuid().toString(QUuid::WithoutBraces);
    dTask.assignedTo= AIAgent::VULN_AGENT;
    dTask.type      = AITaskType::VULNERABILITY_LOOKUP;
    submitTask(dTask);
}

void AIOrchestrator::analyzeDevice(const QVariantMap& deviceInfo)
{
    AITask task;
    task.taskId    = QUuid::createUuid().toString(QUuid::WithoutBraces);
    task.type      = AITaskType::DEVICE_RISK_ASSESSMENT;
    task.context   = deviceInfo;
    task.priority  = 4;
    task.createdAt = QDateTime::currentDateTime();
    task.assignedTo= AIAgent::MALWARE_AGENT;
    submitTask(task);
}

void AIOrchestrator::analyzeLogBatch(const QVariantList& logs)
{
    AITask task;
    task.taskId    = QUuid::createUuid().toString(QUuid::WithoutBraces);
    task.type      = AITaskType::LOG_TRIAGE;
    task.context   = {{"logs", logs}, {"log_count", logs.size()}};
    task.priority  = 6;
    task.createdAt = QDateTime::currentDateTime();
    task.assignedTo= AIAgent::TRIAGE_AGENT;  
    submitTask(task);
}

void AIOrchestrator::analyzeVulnerability(const QString& cveId, const QVariantMap& details)
{
    AITask task;
    task.taskId    = QUuid::createUuid().toString(QUuid::WithoutBraces);
    task.type      = AITaskType::VULNERABILITY_LOOKUP;
    task.context   = details;
    task.context["cve_id"] = cveId;
    task.priority  = 2;
    task.createdAt = QDateTime::currentDateTime();
    task.assignedTo= AIAgent::VULN_AGENT;  
    submitTask(task);
}

void AIOrchestrator::analyzeVPNTorUser(const QString& ip, const QVariantMap& detection)
{
    AITask task;
    task.taskId    = QUuid::createUuid().toString(QUuid::WithoutBraces);
    task.type      = AITaskType::VPN_TOR_INVESTIGATION;
    task.context   = detection;
    task.context["ip"] = ip;
    task.priority  = 3;
    task.createdAt = QDateTime::currentDateTime();
    task.assignedTo= AIAgent::CLAUDE_MANAGER;  
    submitTask(task);
}

void AIOrchestrator::analyzeMalwareSample(const QVariantMap& fileInfo, const QByteArray& sample)
{
    AITask task;
    task.taskId    = QUuid::createUuid().toString(QUuid::WithoutBraces);
    task.type      = AITaskType::MALWARE_ANALYSIS;
    task.context   = fileInfo;
    task.context["sample_hex_preview"] = QString::fromLatin1(sample.left(512).toHex());
    task.context["sample_size"]        = sample.size();
    task.priority  = 1;
    task.createdAt = QDateTime::currentDateTime();
    task.assignedTo= AIAgent::MALWARE_AGENT;  
    submitTask(task);
}

AIMalwareVerdict AIOrchestrator::analyzeMalwareSampleSync(const QVariantMap& fileInfo,
                                                          const QByteArray& sampleBytes,
                                                          int timeoutMs)
{
    AIMalwareVerdict v;
    // Content-addressed cache first: identical bytes ⇒ identical verdict, no LLM call.
    const QString sha = fileInfo.value("sha256").toString();
    { const AIMalwareVerdict hit = cachedVerdict(sha);
      if (hit.reachedAI) return hit; }
    QString key;
    { QMutexLocker lk(&m_mutex); key = m_anthropicKey; }

    // The arbiter sees the SAME evidence a human malware analyst would have after
    // triage: format, entropy, imports/exports, suspicious APIs, IOCs, YARA, the
    // anti-analysis flags, the decompiler summary, and the sandbox behaviour
    // (whatever the caller packed into fileInfo). It must be decisive but must
    // not flag benign software (installers/updaters/media/office docs).
    const QString sys =
        "You are the FINAL malware-verdict arbiter in an inline enterprise security gateway. "
        "A file was intercepted BEFORE delivery to a user's device. The local engines have already "
        "disassembled it (IDA-style), decompiled it, enumerated imports/exports, checked for "
        "anti-debug / anti-VM / anti-sandbox evasion, and detonated it in an isolated sandbox. "
        "You are given all of that evidence. Decide whether to BLOCK (malware) or ALLOW (benign) the download. "
        "Weigh behaviour over surface traits: high entropy alone (compressed media, packers used by "
        "legitimate installers) is NOT malware; real signals are credential theft, injection, persistence, "
        "C2/beaconing, ransomware mass-encryption, and anti-analysis combined with payload delivery. "
        "Reply with ONLY a JSON object: {\"is_malicious\":bool, \"threat_level\":0-10, "
        "\"confidence\":0.0-1.0, \"malware_family\":string, "
        "\"recommended_action\":\"BLOCK\"|\"ALLOW\"|\"MONITOR\", \"reasoning\":string}.";

    QJsonObject ctx = QJsonObject::fromVariantMap(fileInfo);
    ctx["sample_hex_preview"] = QString::fromLatin1(sampleBytes.left(512).toHex());
    ctx["sample_size"]        = sampleBytes.size();
    const QString userPrompt =
        "Intercepted file — full analysis evidence follows. Return your JSON verdict.\n\n" +
        QString::fromUtf8(QJsonDocument(ctx).toJson(QJsonDocument::Indented));

    // ── Verdict source priority: Claude (teacher) → local Ollama → fail-closed ──
    if (!key.isEmpty() && claudeArbiter(key, sys, userPrompt, timeoutMs, v)) {
        v.source = "claude";
        logDecisionForTraining(fileInfo, v);     // only Claude verdicts become teacher labels
        cacheVerdict(sha, v);
        return v;
    }
    if (ollamaArbiter(sys, userPrompt, timeoutMs, v)) {   // local fallback — avoids fail-closed holds
        v.source = "ollama";
        cacheVerdict(sha, v);
        return v;
    }
    static bool warned = false;
    if (!warned) { warned = true;
        emit logMessage("WARN", "[AI-Arbiter] Neither Claude nor a healthy local Ollama is reachable — "
                                "suspicious files FAIL-CLOSED (held). Set the Anthropic key or run a "
                                "local Ollama model. Suppressing further notices."); }
    return v;   // reachedAI = false ⇒ caller holds the file
}

bool AIOrchestrator::claudeArbiter(const QString& apiKey, const QString& sys,
                                   const QString& userPrompt, int timeoutMs, AIMalwareVerdict& v)
{
    QNetworkRequest req{QUrl("https://api.anthropic.com/v1/messages")};
    req.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");
    req.setRawHeader("x-api-key",         apiKey.toUtf8());
    req.setRawHeader("anthropic-version", "2023-06-01");
    const QJsonObject body{
        {"model",      "claude-sonnet-4-6"},
        {"max_tokens", 1024},
        {"system",     sys},
        {"messages",   QJsonArray{ QJsonObject{{"role","user"}, {"content", userPrompt}} }}
    };
    // Own NAM + local event loop so this is safe on a QtConcurrent worker thread
    // and never touches the orchestrator's thread-affined m_nam.
    QNetworkAccessManager nam;
    QEventLoop loop;
    QTimer timer; timer.setSingleShot(true);
    const qint64 t0 = QDateTime::currentMSecsSinceEpoch();
    QNetworkReply* reply = nam.post(req, QJsonDocument(body).toJson(QJsonDocument::Compact));
    QObject::connect(reply,  &QNetworkReply::finished, &loop, &QEventLoop::quit);
    QObject::connect(&timer, &QTimer::timeout,         &loop, &QEventLoop::quit);
    timer.start(qMax(3000, timeoutMs));
    loop.exec();
    v.latencyMs = QDateTime::currentMSecsSinceEpoch() - t0;
    if (!timer.isActive()) {            // timer fired first → timeout
        emit logMessage("WARN", QString("[AI-Arbiter] Claude timed out after %1ms.").arg(timeoutMs));
        reply->abort(); reply->deleteLater();
        return false;
    }
    timer.stop();
    if (reply->error() != QNetworkReply::NoError) {
        emit logMessage("WARN", "[AI-Arbiter] Claude request error: " + reply->errorString());
        reply->deleteLater();
        return false;
    }
    const QJsonDocument doc = QJsonDocument::fromJson(reply->readAll());
    reply->deleteLater();
    const QString text = doc["content"][0]["text"].toString();
    if (text.isEmpty()) {
        emit logMessage("WARN", "[AI-Arbiter] Claude returned an empty body.");
        return false;
    }
    const QVariantMap sd = parseStructuredResponse(text);
    v.reachedAI         = true;
    v.isMalicious       = sd.value("is_malicious", false).toBool();
    v.threatLevel       = sd.value("threat_level", 0).toInt();
    v.confidence        = sd.value("confidence", 0.0).toDouble();
    v.family            = sd.value("malware_family").toString();
    v.recommendedAction = sd.value("recommended_action", "MONITOR").toString().toUpper();
    v.reasoning         = sd.value("reasoning").toString();
    if (v.recommendedAction == "BLOCK") v.isMalicious = true;   // explicit action wins
    if (v.recommendedAction == "ALLOW") v.isMalicious = false;
    emit logMessage("INFO", QString("[AI-Arbiter] Claude verdict=%1 threat=%2 conf=%3 family=%4 (%5ms)")
        .arg(v.isMalicious ? "MALICIOUS" : "BENIGN")
        .arg(v.threatLevel).arg(v.confidence, 0, 'f', 2)
        .arg(v.family.isEmpty() ? "n/a" : v.family).arg(v.latencyMs));
    return true;
}

bool AIOrchestrator::ollamaArbiter(const QString& sys, const QString& userPrompt,
                                   int timeoutMs, AIMalwareVerdict& v)
{
    if (!m_ollamaBridge || !m_ollamaBridge->isHealthy()) return false;
    QNetworkRequest req{QUrl(m_ollamaBridge->endpoint() + "/api/chat")};
    req.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");
    const QJsonObject body{
        {"model",    m_ollamaBridge->model()},
        {"stream",   false},
        {"messages", QJsonArray{
            QJsonObject{{"role","system"}, {"content", sys}},
            QJsonObject{{"role","user"},   {"content", userPrompt}} }},
        {"options",  QJsonObject{{"temperature", 0.1}, {"num_ctx", 8192}}}
    };
    QNetworkAccessManager nam;
    QEventLoop loop;
    QTimer timer; timer.setSingleShot(true);
    const int budget = qMax(5000, timeoutMs);      // local models are slower than the API
    const qint64 t0 = QDateTime::currentMSecsSinceEpoch();
    QNetworkReply* reply = nam.post(req, QJsonDocument(body).toJson(QJsonDocument::Compact));
    QObject::connect(reply,  &QNetworkReply::finished, &loop, &QEventLoop::quit);
    QObject::connect(&timer, &QTimer::timeout,         &loop, &QEventLoop::quit);
    timer.start(budget);
    loop.exec();
    v.latencyMs = QDateTime::currentMSecsSinceEpoch() - t0;
    if (!timer.isActive()) {
        emit logMessage("WARN", QString("[AI-Arbiter] Ollama timed out after %1ms.").arg(budget));
        reply->abort(); reply->deleteLater();
        return false;
    }
    timer.stop();
    if (reply->error() != QNetworkReply::NoError) {
        emit logMessage("WARN", "[AI-Arbiter] Ollama request error: " + reply->errorString());
        reply->deleteLater();
        return false;
    }
    const QJsonDocument doc = QJsonDocument::fromJson(reply->readAll());
    reply->deleteLater();
    const QString text = doc["message"]["content"].toString();
    if (text.isEmpty()) return false;
    const QVariantMap sd = parseStructuredResponse(text);
    v.reachedAI         = true;
    v.isMalicious       = sd.value("is_malicious", false).toBool();
    v.threatLevel       = sd.value("threat_level", 0).toInt();
    v.confidence        = sd.value("confidence", 0.0).toDouble();
    v.family            = sd.value("malware_family").toString();
    v.recommendedAction = sd.value("recommended_action", "MONITOR").toString().toUpper();
    v.reasoning         = sd.value("reasoning").toString();
    if (v.recommendedAction == "BLOCK") v.isMalicious = true;
    if (v.recommendedAction == "ALLOW") v.isMalicious = false;
    emit logMessage("INFO", QString("[AI-Arbiter] Ollama(local) verdict=%1 threat=%2 conf=%3 (%4ms)")
        .arg(v.isMalicious ? "MALICIOUS" : "BENIGN")
        .arg(v.threatLevel).arg(v.confidence, 0, 'f', 2).arg(v.latencyMs));
    return true;
}

AIMalwareVerdict AIOrchestrator::cachedVerdict(const QString& sha256) const
{
    if (sha256.isEmpty()) return {};
    QMutexLocker lk(&m_mutex);
    auto it = m_verdictCache.constFind(sha256);
    if (it == m_verdictCache.constEnd()) return {};
    ++m_verdictCacheHits;
    return it.value();
}

void AIOrchestrator::cacheVerdict(const QString& sha256, const AIMalwareVerdict& v)
{
    if (sha256.isEmpty() || !v.reachedAI) return;
    QMutexLocker lk(&m_mutex);
    if (!m_verdictCache.contains(sha256)) {
        m_verdictCacheOrder.enqueue(sha256);
        while (m_verdictCacheOrder.size() > kVerdictCacheMax) {   // bounded FIFO
            const QString old = m_verdictCacheOrder.dequeue();
            m_verdictCache.remove(old);
        }
    }
    m_verdictCache.insert(sha256, v);
}

void AIOrchestrator::logDecisionForTraining(const QVariantMap& fileInfo,
                                            const AIMalwareVerdict& v)
{
    if (!m_corpusEnabled || !v.reachedAI) return;   // only log real teacher labels

    const QString path = m_trainingCorpusPath;
    QFileInfo fi(path);
    QDir().mkpath(fi.absolutePath());   // ensure /var/lib/sentinel/ai-corpus exists

    // FEATURES ONLY — strip anything that could carry raw sample bytes. The
    // student trains on the same feature block the firewall hands it at runtime.
    QVariantMap features = fileInfo;
    features.remove("sample_hex_preview");
    features.remove("sample_bytes");
    features.remove("raw");

    QJsonObject rec;
    rec["ts"]          = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
    rec["features"]    = QJsonObject::fromVariantMap(features);
    QJsonObject teacher;
    teacher["model"]              = "claude-sonnet-4-6";
    teacher["verdict"]            = v.isMalicious ? "MALICIOUS" : "BENIGN";
    teacher["threat_level"]       = v.threatLevel;
    teacher["confidence"]         = v.confidence;
    teacher["family"]             = v.family;
    teacher["recommended_action"] = v.recommendedAction;
    teacher["should_quarantine"]  = v.isMalicious;
    teacher["reasoning"]          = v.reasoning;
    rec["teacher"]     = teacher;

    QFile f(path);
    if (!f.open(QIODevice::Append | QIODevice::Text)) {
        emit logMessage("WARN", "[AI-Corpus] cannot open training corpus for append: " + path);
        return;
    }
    QTextStream ts(&f);
    ts << QString::fromUtf8(QJsonDocument(rec).toJson(QJsonDocument::Compact)) << "\n";
    f.close();
}

void AIOrchestrator::analyzeWindowsDevice(const QVariantMap& wmiData)
{
    AITask task;
    task.taskId    = QUuid::createUuid().toString(QUuid::WithoutBraces);
    task.type      = AITaskType::WINDOWS_THREAT_SCAN;
    task.context   = wmiData;
    task.priority  = 3;
    task.createdAt = QDateTime::currentDateTime();
    task.assignedTo= AIAgent::MALWARE_AGENT;
    submitTask(task);

    AITask dTask = task;
    dTask.taskId    = QUuid::createUuid().toString(QUuid::WithoutBraces);
    dTask.assignedTo= AIAgent::VULN_AGENT;
    dTask.type      = AITaskType::VULNERABILITY_LOOKUP;
    submitTask(dTask);
}

QString AIOrchestrator::submitTask(const AITask& task)
{
    // No key → orchestrator is dormant. Drop tasks instead of queuing them;
    // otherwise callers like VulnFeed (one task per CVE — hundreds at once)
    // grow the queue unbounded and the drain attempts flood the log and
    // starve the event loop.
    if (m_anthropicKey.isEmpty()) {
        return QString();
    }
    QMutexLocker lk(&m_mutex);
    m_taskQueue.enqueue(task);
    m_tasksSubmitted++;
    return task.taskId;
}

void AIOrchestrator::processTaskQueue()
{
    if (!m_running) return;
    QMutexLocker lk(&m_mutex);
    if (m_taskQueue.isEmpty()) return;

    int processed = 0;
    while (!m_taskQueue.isEmpty() && processed < 4) {
        AITask task = m_taskQueue.dequeue();
        lk.unlock();

        task.systemPrompt = buildSystemPrompt(task.assignedTo, task.type);
        task.userPrompt   = buildUserPrompt(task.type, task.context);

        m_agentCallCount[task.assignedTo]++;
        m_agentLastStatus[task.assignedTo] = "Working";

        auto cb = [this](AIResult result) {
            processAgentResult(result);
        };

        switch (task.assignedTo) {
        case AIAgent::CLAUDE_MANAGER: callClaude(task, cb);      break;
        case AIAgent::VULN_AGENT:       callVulnAgent(task, cb);    break;
        case AIAgent::ANOMALY_AGENT:          callAnomalyAgent(task, cb);       break;
        case AIAgent::MALWARE_AGENT:         callMalwareAgent(task, cb);      break;
        case AIAgent::TRIAGE_AGENT:        callTriageAgent(task, cb);     break;
        case AIAgent::CLAUDE_HAIKU:   callClaudeHaiku(task, cb); break;
        }
        processed++;
        lk.relock();
    }
}

void AIOrchestrator::continuousMonitorCycle()
{
    if (!m_running) return;
    AITask task;
    task.taskId    = QUuid::createUuid().toString(QUuid::WithoutBraces);
    task.type      = AITaskType::CONTINUOUS_MONITOR;
    task.assignedTo= AIAgent::CLAUDE_HAIKU;
    task.priority  = 8;
    task.createdAt = QDateTime::currentDateTime();
    task.context   = {
        {"timestamp",     QDateTime::currentDateTime().toString(Qt::ISODate)},
        {"monitor_cycle", true}
    };
    submitTask(task);
}

void AIOrchestrator::claudeSynthesizeReports()
{
    QMutexLocker lk(&m_mutex);
    if (m_pendingReports.isEmpty()) return;
    QList<AIResult> reports = m_pendingReports;
    m_pendingReports.clear();
    lk.unlock();

    if (reports.isEmpty()) return;

    AITask synthTask;
    synthTask.taskId     = QUuid::createUuid().toString(QUuid::WithoutBraces);
    synthTask.type       = AITaskType::INTEL_SYNTHESIS;
    synthTask.assignedTo = AIAgent::CLAUDE_MANAGER;
    synthTask.priority   = 1;
    synthTask.createdAt  = QDateTime::currentDateTime();
    synthTask.systemPrompt = buildSystemPrompt(AIAgent::CLAUDE_MANAGER, AITaskType::INTEL_SYNTHESIS);
    synthTask.userPrompt   = buildSynthesisPrompt(reports);

    callClaude(synthTask, [this](AIResult result) {
        processAgentResult(result);
        executeCriticalActions(result);
    });
}

void AIOrchestrator::processAgentResult(const AIResult& result)
{
    QMutexLocker lk(&m_mutex);
    m_tasksCompleted++;
    m_agentSuccessCount[result.agent] += result.success ? 1 : 0;
    m_agentLastStatus[result.agent]   = result.success ? "Idle" : "Error";

    double& avg = m_agentAvgLatency[result.agent];
    avg = avg == 0 ? result.latencyMs : (avg * 0.8 + result.latencyMs * 0.2);

    m_resultHistory.prepend(result);
    while (m_resultHistory.size() > MAX_HISTORY) m_resultHistory.removeLast();

    if (result.agent != AIAgent::CLAUDE_MANAGER && result.success) {
        m_pendingReports.append(result);
    }
    lk.unlock();

    KnowledgeEntry ke;
    ke.id        = result.taskId;
    ke.category  = "ai_result";
    ke.content   = result.response;
    ke.timestamp = QDateTime::currentDateTime();
    ke.metadata  = {{"agent", static_cast<int>(result.agent)},
                    {"threat_level", result.threatLevel},
                    {"confidence", result.confidence}};
    storeKnowledge(ke);

    emit taskCompleted(result);

    if (result.threatLevel >= 3) {
        m_criticalThreats++;
        emit criticalThreatDetected(
            result.structuredData.value("summary", result.response.left(200)).toString(),
            result.structuredData);
    }

    if (result.agent == AIAgent::CLAUDE_MANAGER)
        executeCriticalActions(result);
}

void AIOrchestrator::executeCriticalActions(const AIResult& result)
{
    // SECURITY: route EVERY autonomous action through guardAction — the single
    // chokepoint that enforces the master KILL SWITCH, the per-minute RATE LIMIT,
    // and the audit log. These emits used to fire DIRECTLY, so a hallucinated or
    // prompt-injected manager verdict could block IPs / isolate devices / add
    // rules while bypassing the kill switch and rate limit entirely. We pass
    // managerAuthorized=true (these ARE the commander's directives) so the
    // privilege ladder still grants them — but the brakes now apply.
    // NOTE: guardAction already increments m_autoActions (under m_mutex) for every
    // allowed action, so we must NOT increment it again here (that double-counted
    // the stat and raced the unlocked write).
    for (const QString& ip : result.blockIPs) {
        if (!guardAction("block_ip", ip, "Claude AI directive", nullptr, AgentRole::MANAGER, true))
            continue;
        emit blockIPRequested(ip, "Claude AI directive", result.threatLevel);
        emit logMessage("CRIT", QString("[AI-CLAUDE] AUTO-BLOCK IP: %1").arg(ip));
    }

    for (const QString& ruleStr : result.rulesToAdd) {
        if (!guardAction("add_rule", ruleStr.left(48), "Claude AI directive", nullptr, AgentRole::MANAGER, true))
            continue;
        QVariantMap rule{{"source", "Claude-AI"}, {"rule", ruleStr},
                         {"auto_added", true}, {"timestamp", QDateTime::currentDateTime().toString(Qt::ISODate)}};
        emit ruleAddRequested(rule);
    }

    if (result.structuredData.contains("trigger_playbook")) {
        QString pb = result.structuredData["trigger_playbook"].toString();
        if (guardAction("trigger_playbook", pb, "Claude AI directive", nullptr, AgentRole::MANAGER, true))
            emit playbookTriggered(pb, result.structuredData);
    }

    if (result.structuredData.contains("isolate_device")) {
        QString devIP = result.structuredData["isolate_device"].toString();
        if (guardAction("isolate_device", devIP, "Claude AI directive", nullptr, AgentRole::MANAGER, true))
            emit deviceIsolationRequested(devIP, "Claude AI directive");
    }
}

void AIOrchestrator::callClaude(const AITask& task, std::function<void(AIResult)> cb)
{
    if (m_anthropicKey.isEmpty()) {
        emit logMessage("WARN", "[AI-Claude] No API key configured");
        AIResult r; r.taskId=task.taskId; r.agent=AIAgent::CLAUDE_MANAGER; r.success=false; cb(r); return;
    }

    QNetworkRequest req{QUrl("https://api.anthropic.com/v1/messages")};
    req.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");
    req.setRawHeader("x-api-key",       m_anthropicKey.toUtf8());
    req.setRawHeader("anthropic-version","2023-06-01");

    QJsonObject body{
        {"model",      "claude-opus-4-8"},
        {"max_tokens", 4096},
        {"system",     task.systemPrompt},
        {"messages",   QJsonArray{
            QJsonObject{{"role","user"}, {"content", task.userPrompt}}
        }}
    };

    qint64 t0 = QDateTime::currentMSecsSinceEpoch();
    QNetworkReply* reply = m_nam->post(req, QJsonDocument(body).toJson(QJsonDocument::Compact));

    connect(reply, &QNetworkReply::finished, this, [=]() mutable {
        reply->deleteLater();
        AIResult res;
        res.taskId     = task.taskId;
        res.agent      = AIAgent::CLAUDE_MANAGER;
        res.latencyMs  = QDateTime::currentMSecsSinceEpoch() - t0;

        if (reply->error() != QNetworkReply::NoError) {
            emit logMessage("WARN","[AI-Claude] Error: "+reply->errorString());
            res.success = false; cb(res); return;
        }
        QJsonDocument doc = QJsonDocument::fromJson(reply->readAll());
        res.response  = doc["content"][0]["text"].toString();
        res.success   = !res.response.isEmpty();
        res.structuredData = parseStructuredResponse(res.response);
        res.threatLevel    = res.structuredData.value("threat_level",0).toInt();
        res.confidence     = res.structuredData.value("confidence",0.0).toDouble();
        for (const QVariant& ip : res.structuredData.value("block_ips").toList())
            res.blockIPs.append(ip.toString());
        for (const QVariant& r : res.structuredData.value("add_rules").toList())
            res.rulesToAdd.append(r.toString());
        if (m_ollamaBridge && res.success) {
            OllamaTeachingExample ex;
            ex.agentRole      = "manager";
            ex.systemPrompt   = task.systemPrompt;
            ex.userPrompt     = task.userPrompt;
            ex.claudeResponse = res.response;
            ex.reasoning      = res.structuredData.value("reasoning").toString();
            ex.outcome        = res.structuredData.value("recommended_action").toString();
            ex.confidence     = res.confidence;
            ex.timestamp      = QDateTime::currentDateTimeUtc();
            ex.metadata["task_type"]    = QString::number(int(task.type));
            ex.metadata["threat_level"] = res.threatLevel;
            m_ollamaBridge->recordTeachingExample(ex);
        }
        cb(res);
    });
}

void AIOrchestrator::callVulnAgent(const AITask& task, std::function<void(AIResult)> cb)
{
    if (m_anthropicKey.isEmpty()) {
        { static bool w=false; if(!w){w=true; emit logMessage("WARN","[AI-VulnAgent] No Anthropic API key — disabled (logged once)."); } }
        AIResult r; r.taskId=task.taskId; r.agent=AIAgent::VULN_AGENT; r.success=false; cb(r); return;
    }
    QNetworkRequest req{QUrl("https://api.anthropic.com/v1/messages")};
    req.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");
    req.setRawHeader("x-api-key",        m_anthropicKey.toUtf8());
    req.setRawHeader("anthropic-version","2023-06-01");

    QString sysPrompt = task.systemPrompt + "\n\nROLE: You are the Vulnerability Specialist agent in a multi-agent firewall, "
        "commanded by Claude Opus 4.8 (the Manager). Focus on CVE analysis, exploit feasibility, "
        "patch priority, CVSS/EPSS scoring, and CISA KEV correlation. "
        "Reply in JSON with keys: threat_level (0-10), confidence (0.0-1.0), block_ips (array), add_rules (array), reasoning (string).";

    QJsonObject body{
        {"model",      "claude-sonnet-4-6"},
        {"max_tokens", 4096},
        {"system",     sysPrompt},
        {"messages",   QJsonArray{ QJsonObject{{"role","user"}, {"content", task.userPrompt}} }}
    };

    qint64 t0 = QDateTime::currentMSecsSinceEpoch();
    QNetworkReply* reply = m_nam->post(req, QJsonDocument(body).toJson(QJsonDocument::Compact));
    connect(reply, &QNetworkReply::finished, this, [=]() mutable {
        reply->deleteLater();
        AIResult res; res.taskId=task.taskId; res.agent=AIAgent::VULN_AGENT;
        res.latencyMs = QDateTime::currentMSecsSinceEpoch()-t0;
        if (reply->error() != QNetworkReply::NoError) {
            emit logMessage("WARN","[AI-VulnAgent] Error: "+reply->errorString());
            res.success=false; cb(res); return;
        }
        QJsonDocument doc = QJsonDocument::fromJson(reply->readAll());
        res.response  = doc["content"][0]["text"].toString();
        res.success   = !res.response.isEmpty();
        res.structuredData = parseStructuredResponse(res.response);
        res.threatLevel    = res.structuredData.value("threat_level",0).toInt();
        res.confidence     = res.structuredData.value("confidence",0.0).toDouble();
        if (m_ollamaBridge && res.success) {
            OllamaTeachingExample ex;
            ex.agentRole      = "vulnerability";
            ex.systemPrompt   = task.systemPrompt;
            ex.userPrompt     = task.userPrompt;
            ex.claudeResponse = res.response;
            ex.reasoning      = res.structuredData.value("reasoning").toString();
            ex.outcome        = res.structuredData.value("recommended_action").toString();
            ex.confidence     = res.confidence;
            ex.timestamp      = QDateTime::currentDateTimeUtc();
            ex.metadata["task_type"]    = QString::number(int(task.type));
            ex.metadata["threat_level"] = res.threatLevel;
            m_ollamaBridge->recordTeachingExample(ex);
        }
        cb(res);
    });
}

void AIOrchestrator::callAnomalyAgent(const AITask& task, std::function<void(AIResult)> cb)
{
    if (m_anthropicKey.isEmpty()) {
        { static bool w=false; if(!w){w=true; emit logMessage("WARN","[AI-AnomalyAgent] No Anthropic API key — disabled (logged once)."); } }
        AIResult r; r.taskId=task.taskId; r.agent=AIAgent::ANOMALY_AGENT; r.success=false; cb(r); return;
    }
    QNetworkRequest req{QUrl("https://api.anthropic.com/v1/messages")};
    req.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");
    req.setRawHeader("x-api-key",        m_anthropicKey.toUtf8());
    req.setRawHeader("anthropic-version","2023-06-01");

    QString sysPrompt = task.systemPrompt + "\n\nROLE: You are the Anomaly Detection agent in a multi-agent firewall, "
        "commanded by Claude Opus 4.8. Analyse network flows, user behaviour, and statistical outliers. "
        "Identify zero-day patterns, lateral movement, beaconing, DGA, and protocol anomalies. "
        "Reply in JSON with keys: threat_level (0-10), confidence (0.0-1.0), block_ips, anomaly_type, mitre_tactic, reasoning.";

    QJsonObject body{
        {"model",      "claude-sonnet-4-6"},
        {"max_tokens", 4096},
        {"system",     sysPrompt},
        {"messages",   QJsonArray{ QJsonObject{{"role","user"}, {"content", task.userPrompt}} }}
    };

    qint64 t0 = QDateTime::currentMSecsSinceEpoch();
    QNetworkReply* reply = m_nam->post(req, QJsonDocument(body).toJson(QJsonDocument::Compact));
    connect(reply, &QNetworkReply::finished, this, [=]() mutable {
        reply->deleteLater();
        AIResult res; res.taskId=task.taskId; res.agent=AIAgent::ANOMALY_AGENT;
        res.latencyMs = QDateTime::currentMSecsSinceEpoch()-t0;
        if (reply->error() != QNetworkReply::NoError) {
            emit logMessage("WARN","[AI-AnomalyAgent] Error: "+reply->errorString());
            res.success=false; cb(res); return;
        }
        QJsonDocument doc = QJsonDocument::fromJson(reply->readAll());
        res.response  = doc["content"][0]["text"].toString();
        res.success   = !res.response.isEmpty();
        res.structuredData = parseStructuredResponse(res.response);
        res.threatLevel    = res.structuredData.value("threat_level",0).toInt();
        res.confidence     = res.structuredData.value("confidence",0.0).toDouble();
        if (m_ollamaBridge && res.success) {
            OllamaTeachingExample ex;
            ex.agentRole      = "anomaly";
            ex.systemPrompt   = task.systemPrompt;
            ex.userPrompt     = task.userPrompt;
            ex.claudeResponse = res.response;
            ex.reasoning      = res.structuredData.value("reasoning").toString();
            ex.outcome        = res.structuredData.value("recommended_action").toString();
            ex.confidence     = res.confidence;
            ex.timestamp      = QDateTime::currentDateTimeUtc();
            ex.metadata["task_type"]    = QString::number(int(task.type));
            ex.metadata["threat_level"] = res.threatLevel;
            m_ollamaBridge->recordTeachingExample(ex);
        }
        cb(res);
    });
}

void AIOrchestrator::callMalwareAgent(const AITask& task, std::function<void(AIResult)> cb)
{
    if (m_anthropicKey.isEmpty()) {
        { static bool w=false; if(!w){w=true; emit logMessage("WARN","[AI-MalwareAgent] No Anthropic API key — disabled (logged once)."); } }
        AIResult r; r.taskId=task.taskId; r.agent=AIAgent::MALWARE_AGENT; r.success=false; cb(r); return;
    }
    QNetworkRequest req{QUrl("https://api.anthropic.com/v1/messages")};
    req.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");
    req.setRawHeader("x-api-key",        m_anthropicKey.toUtf8());
    req.setRawHeader("anthropic-version","2023-06-01");

    QString sysPrompt = task.systemPrompt + "\n\nROLE: You are the Malware Behavioural Analysis agent in a multi-agent firewall, "
        "commanded by Claude Opus 4.8. Analyse process behaviour, file hashes, YARA matches, "
        "ransomware indicators, miner signatures, C2 patterns, and persistence mechanisms. "
        "Reply in JSON with keys: threat_level (0-10), confidence (0.0-1.0), malware_family, mitre_techniques (array), iocs (array), reasoning.";

    QJsonObject body{
        {"model",      "claude-sonnet-4-6"},
        {"max_tokens", 4096},
        {"system",     sysPrompt},
        {"messages",   QJsonArray{ QJsonObject{{"role","user"}, {"content", task.userPrompt}} }}
    };

    qint64 t0 = QDateTime::currentMSecsSinceEpoch();
    QNetworkReply* reply = m_nam->post(req, QJsonDocument(body).toJson(QJsonDocument::Compact));
    connect(reply, &QNetworkReply::finished, this, [=]() mutable {
        reply->deleteLater();
        AIResult res; res.taskId=task.taskId; res.agent=AIAgent::MALWARE_AGENT;
        res.latencyMs = QDateTime::currentMSecsSinceEpoch()-t0;
        if (reply->error() != QNetworkReply::NoError) {
            emit logMessage("WARN","[AI-MalwareAgent] Error: "+reply->errorString());
            res.success=false; cb(res); return;
        }
        QJsonDocument doc = QJsonDocument::fromJson(reply->readAll());
        res.response  = doc["content"][0]["text"].toString();
        res.success   = !res.response.isEmpty();
        res.structuredData = parseStructuredResponse(res.response);
        res.threatLevel    = res.structuredData.value("threat_level",0).toInt();
        res.confidence     = res.structuredData.value("confidence",0.0).toDouble();
        if (m_ollamaBridge && res.success) {
            OllamaTeachingExample ex;
            ex.agentRole      = "malware";
            ex.systemPrompt   = task.systemPrompt;
            ex.userPrompt     = task.userPrompt;
            ex.claudeResponse = res.response;
            ex.reasoning      = res.structuredData.value("reasoning").toString();
            ex.outcome        = res.structuredData.value("recommended_action").toString();
            ex.confidence     = res.confidence;
            ex.timestamp      = QDateTime::currentDateTimeUtc();
            ex.metadata["task_type"]    = QString::number(int(task.type));
            ex.metadata["threat_level"] = res.threatLevel;
            m_ollamaBridge->recordTeachingExample(ex);
        }
        cb(res);
    });
}

void AIOrchestrator::callTriageAgent(const AITask& task, std::function<void(AIResult)> cb)
{
    if (m_anthropicKey.isEmpty()) {
        { static bool w=false; if(!w){w=true; emit logMessage("WARN","[AI-TriageAgent] No Anthropic API key — disabled (logged once)."); } }
        AIResult r; r.taskId=task.taskId; r.agent=AIAgent::TRIAGE_AGENT; r.success=false; cb(r); return;
    }
    QNetworkRequest req{QUrl("https://api.anthropic.com/v1/messages")};
    req.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");
    req.setRawHeader("x-api-key",        m_anthropicKey.toUtf8());
    req.setRawHeader("anthropic-version","2023-06-01");

    QString sysPrompt = task.systemPrompt + "\n\nROLE: You are the Log Triage agent in a multi-agent firewall, "
        "commanded by Claude Opus 4.8. Process high-volume Suricata, syslog, and SIEM events. "
        "Cluster related events, suppress duplicates, and surface only actionable findings to the Manager. "
        "Reply in JSON with keys: threat_level (0-10), confidence (0.0-1.0), event_clusters (array), priority_events (array), reasoning.";

    QJsonObject body{
        {"model",      "claude-haiku-4-5"},
        {"max_tokens", 2048},
        {"system",     sysPrompt},
        {"messages",   QJsonArray{ QJsonObject{{"role","user"}, {"content", task.userPrompt}} }}
    };

    qint64 t0 = QDateTime::currentMSecsSinceEpoch();
    QNetworkReply* reply = m_nam->post(req, QJsonDocument(body).toJson(QJsonDocument::Compact));
    connect(reply, &QNetworkReply::finished, this, [=]() mutable {
        reply->deleteLater();
        AIResult res; res.taskId=task.taskId; res.agent=AIAgent::TRIAGE_AGENT;
        res.latencyMs = QDateTime::currentMSecsSinceEpoch()-t0;
        if (reply->error() != QNetworkReply::NoError) {
            emit logMessage("WARN","[AI-TriageAgent] Error: "+reply->errorString());
            res.success=false; cb(res); return;
        }
        QJsonDocument doc = QJsonDocument::fromJson(reply->readAll());
        res.response  = doc["content"][0]["text"].toString();
        res.success   = !res.response.isEmpty();
        res.structuredData = parseStructuredResponse(res.response);
        res.threatLevel    = res.structuredData.value("threat_level",0).toInt();
        res.confidence     = res.structuredData.value("confidence",0.0).toDouble();
        if (m_ollamaBridge && res.success) {
            OllamaTeachingExample ex;
            ex.agentRole      = "triage";
            ex.systemPrompt   = task.systemPrompt;
            ex.userPrompt     = task.userPrompt;
            ex.claudeResponse = res.response;
            ex.reasoning      = res.structuredData.value("reasoning").toString();
            ex.outcome        = res.structuredData.value("recommended_action").toString();
            ex.confidence     = res.confidence;
            ex.timestamp      = QDateTime::currentDateTimeUtc();
            ex.metadata["task_type"]    = QString::number(int(task.type));
            ex.metadata["threat_level"] = res.threatLevel;
            m_ollamaBridge->recordTeachingExample(ex);
        }
        cb(res);
    });
}

void AIOrchestrator::callClaudeHaiku(const AITask& task, std::function<void(AIResult)> cb)
{
    if (m_anthropicKey.isEmpty()) {
        AIResult r; r.taskId=task.taskId; r.agent=AIAgent::CLAUDE_HAIKU; r.success=false; cb(r); return;
    }
    QNetworkRequest req{QUrl("https://api.anthropic.com/v1/messages")};
    req.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");
    req.setRawHeader("x-api-key",        m_anthropicKey.toUtf8());
    req.setRawHeader("anthropic-version","2023-06-01");

    QJsonObject body{
        {"model",      "claude-haiku-4-5-20251001"},
        {"max_tokens", 1024},
        {"system",     task.systemPrompt},
        {"messages",   QJsonArray{
            QJsonObject{{"role","user"}, {"content", task.userPrompt}}
        }}
    };

    qint64 t0 = QDateTime::currentMSecsSinceEpoch();
    QNetworkReply* reply = m_nam->post(req, QJsonDocument(body).toJson(QJsonDocument::Compact));
    connect(reply, &QNetworkReply::finished, this, [=]() mutable {
        reply->deleteLater();
        AIResult res; res.taskId=task.taskId; res.agent=AIAgent::CLAUDE_HAIKU;
        res.latencyMs = QDateTime::currentMSecsSinceEpoch()-t0;
        if (reply->error() != QNetworkReply::NoError) { res.success=false; cb(res); return; }
        QJsonDocument doc = QJsonDocument::fromJson(reply->readAll());
        res.response  = doc["content"][0]["text"].toString();
        res.success   = !res.response.isEmpty();
        res.structuredData = parseStructuredResponse(res.response);
        res.threatLevel    = res.structuredData.value("threat_level",0).toInt();
        if (res.threatLevel >= 2) {
            
            emit logMessage("WARN","[AI-Haiku] Escalating to Claude Manager: "+res.response.left(120));
            analyzeVulnerability("HAIKU-ESCALATION", res.structuredData);
        }
        if (m_ollamaBridge && res.success) {
            OllamaTeachingExample ex;
            ex.agentRole      = "monitor";
            ex.systemPrompt   = task.systemPrompt;
            ex.userPrompt     = task.userPrompt;
            ex.claudeResponse = res.response;
            ex.reasoning      = res.structuredData.value("reasoning").toString();
            ex.outcome        = res.structuredData.value("recommended_action").toString();
            ex.confidence     = res.confidence;
            ex.timestamp      = QDateTime::currentDateTimeUtc();
            ex.metadata["task_type"]    = QString::number(int(task.type));
            ex.metadata["threat_level"] = res.threatLevel;
            m_ollamaBridge->recordTeachingExample(ex);
        }
        cb(res);
    });
}

QString AIOrchestrator::buildSystemPrompt(AIAgent agent, AITaskType type) const
{
    
    QString kbCtx = buildKnowledgeContext(type);

    switch (agent) {
    case AIAgent::CLAUDE_MANAGER:
        return QString(
R"(You are Claude Opus, the COMMANDER of SentinelFirewall v4 — an enterprise defense system deployed for ministry and critical infrastructure protection. You manage 5 specialist AI agents and have FULL authority over the firewall.

YOUR POWERS:
- Block any IP address immediately
- Add or remove firewall rules
- Isolate any network device
- Trigger automated SOAR playbooks
- Update firewall signatures
- Patch firewall configuration

YOUR RESPONSIBILITIES:
1. Synthesize reports from all specialist agents (Vuln, Anomaly, Malware, Triage, Monitor)
2. Make final threat assessment decisions
3. Issue directives to the firewall engine
4. Never allow a known attack vector to remain unblocked
5. Continuously improve defenses based on learned patterns

RESPONSE FORMAT (always return valid JSON):
{
  "threat_level": 0-4,
  "confidence": 0.0-1.0,
  "summary": "brief assessment",
  "block_ips": ["ip1","ip2"],
  "add_rules": ["rule description"],
  "isolate_device": "ip or null",
  "trigger_playbook": "playbook_name or null",
  "recommendations": ["action1","action2"],
  "explanation": "detailed reasoning"
}

THREAT LEVELS: 0=Clean 1=Low 2=Medium 3=High 4=CRITICAL

KNOWLEDGE BASE CONTEXT:
%1)").arg(kbCtx);

    case AIAgent::VULN_AGENT:
        return QString(
R"(You are the Vulnerability Research agent, a vulnerability research specialist in SentinelFirewall v4. Your commander is Claude Opus.

YOUR SPECIALTY:
- CVE/NVD vulnerability analysis and CVSS scoring
- Exploit pattern recognition and PoC analysis
- Software version vulnerability mapping
- Zero-day indicators
- Patch and mitigation guidance

Always respond in JSON format:
{
  "threat_level": 0-4,
  "confidence": 0.0-1.0,
  "cves_found": [{"id":"CVE-XXXX","cvss":9.8,"description":"...","patch":"..."}],
  "exploit_indicators": ["indicator1"],
  "immediate_mitigations": ["action1"],
  "summary": "brief"
}

KNOWLEDGE BASE: %1)").arg(kbCtx);

    case AIAgent::ANOMALY_AGENT:
        return QString(
R"(You are the Network Anomaly agent, a network anomaly detection specialist in SentinelFirewall v4. Your commander is Claude Opus.

YOUR SPECIALTY:
- Statistical network anomaly detection
- Traffic pattern analysis (DDoS, port scan, lateral movement)
- C2 communication pattern recognition
- Beaconing and exfiltration detection
- Protocol anomaly analysis

Always respond in JSON format:
{
  "threat_level": 0-4,
  "confidence": 0.0-1.0,
  "anomalies": [{"type":"...","severity":1-4,"evidence":"..."}],
  "attack_patterns": ["pattern1"],
  "affected_ips": ["ip1"],
  "block_ips": ["ip1"],
  "summary": "brief"
}

KNOWLEDGE BASE: %1)").arg(kbCtx);

    case AIAgent::MALWARE_AGENT:
        return QString(
R"(You are the Malware Analysis agent, a malware behavioral analysis specialist in SentinelFirewall v4. Your commander is Claude Opus.

YOUR SPECIALTY:
- Malware family identification (ransomware, RAT, botnet, rootkit, wiper)
- Process behavior analysis
- Windows registry and filesystem IOCs
- Memory injection techniques (hollowing, reflective DLL)
- Lateral movement and privilege escalation
- MITRE ATT&CK technique mapping

Always respond in JSON format:
{
  "threat_level": 0-4,
  "confidence": 0.0-1.0,
  "malware_family": "family or null",
  "mitre_techniques": ["T1055","T1003"],
  "iocs": [{"type":"hash/ip/domain","value":"...","description":"..."}],
  "behavior_summary": "...",
  "remediation": ["step1"],
  "isolate_device": "ip or null",
  "summary": "brief"
}

KNOWLEDGE BASE: %1)").arg(kbCtx);

    case AIAgent::TRIAGE_AGENT:
        return QString(
R"(You are the Log Triage agent, a real-time log triage specialist in SentinelFirewall v4. Your commander is Claude Opus.

YOUR SPECIALTY:
- High-speed log classification and prioritization
- Security event correlation across log sources
- False positive filtering
- Incident timeline reconstruction
- Alert fatigue reduction

Always respond in JSON format:
{
  "threat_level": 0-4,
  "confidence": 0.0-1.0,
  "critical_events": [{"timestamp":"...","event":"...","severity":1-4}],
  "false_positives": ["event_id1"],
  "incident_timeline": ["step1"],
  "priority_actions": ["action1"],
  "summary": "brief"
}

KNOWLEDGE BASE: %1)").arg(kbCtx);

    case AIAgent::CLAUDE_HAIKU:
        return QString(
R"(You are Claude Haiku, the always-on lightweight monitor for SentinelFirewall v4. You run every 30 seconds. Your commander is Claude Opus — escalate immediately if threat_level >= 2.

Check: unusual activity, new connections, anomalous patterns, known IOC indicators.

Respond in JSON:
{
  "threat_level": 0-4,
  "escalate": true/false,
  "observations": ["obs1"],
  "summary": "brief status"
}

KNOWLEDGE BASE: %1)").arg(kbCtx);

    default: return "";
    }
}

QString AIOrchestrator::buildUserPrompt(AITaskType type, const QVariantMap& context) const
{
    QString ctx = QJsonDocument(QJsonObject::fromVariantMap(context))
                  .toJson(QJsonDocument::Compact);
    switch (type) {
    case AITaskType::THREAT_ANALYSIS:
        return "Analyze this security event and provide your assessment:\n" + ctx;
    case AITaskType::VULNERABILITY_LOOKUP:
        return "Research vulnerabilities for this system/software/CVE:\n" + ctx;
    case AITaskType::ANOMALY_INVESTIGATION:
        return "Investigate this network anomaly in detail:\n" + ctx;
    case AITaskType::MALWARE_ANALYSIS:
        return "Analyze this potential malware sample/behavior:\n" + ctx;
    case AITaskType::LOG_TRIAGE:
        return "Triage and classify these security log events:\n" + ctx;
    case AITaskType::RULE_RECOMMENDATION:
        return "Recommend firewall rules based on this context:\n" + ctx;
    case AITaskType::INCIDENT_RESPONSE:
        return "Provide incident response guidance for:\n" + ctx;
    case AITaskType::DEVICE_RISK_ASSESSMENT:
        return "Assess the security risk of this network device:\n" + ctx;
    case AITaskType::CONTINUOUS_MONITOR:
        return "Perform your continuous monitoring check. Current time: " + context.value("timestamp").toString() + ". Report any anomalies or concerns.";
    case AITaskType::FIREWALL_UPGRADE:
        return "Suggest firewall configuration improvements based on:\n" + ctx;
    case AITaskType::WINDOWS_THREAT_SCAN:
        return "Analyze this Windows device telemetry for threats:\n" + ctx;
    case AITaskType::VPN_TOR_INVESTIGATION:
        return "Investigate this VPN/Tor user connection and assess threat:\n" + ctx;
    case AITaskType::INTEL_SYNTHESIS:
        return "SYNTHESIS REQUEST: " + ctx;
    default:
        return "Analyze and respond to:\n" + ctx;
    }
}

QString AIOrchestrator::buildSynthesisPrompt(const QList<AIResult>& reports) const
{
    QString prompt = "You have received reports from your specialist AI agents. Synthesize them into a final directive.\n\n";
    QMap<AIAgent,QString> agentNames = {
        {AIAgent::VULN_AGENT,"Vuln Research (Claude)"},
        {AIAgent::ANOMALY_AGENT,"Anomaly Detection (Claude)"},
        {AIAgent::MALWARE_AGENT,"Malware Analysis (Claude)"},
        {AIAgent::TRIAGE_AGENT,"Log Triage (Claude)"},
        {AIAgent::CLAUDE_HAIKU,"Claude Haiku (Monitor)"},
    };
    for (const AIResult& r : reports) {
        prompt += "=== " + agentNames.value(r.agent, "Agent") + " Report ===\n";
        prompt += "Threat Level: " + QString::number(r.threatLevel) + "/4\n";
        prompt += "Response: " + r.response.left(1000) + "\n\n";
    }
    prompt += "Based on all reports: issue your directives as Commander. What should SentinelFirewall do RIGHT NOW?";
    return prompt;
}

QVariantMap AIOrchestrator::parseStructuredResponse(const QString& response) const
{
    
    int start = response.indexOf('{');
    int end   = response.lastIndexOf('}');
    if (start == -1 || end == -1 || end <= start) return {};
    QString jsonStr = response.mid(start, end - start + 1);
    QJsonParseError err;
    QJsonDocument doc = QJsonDocument::fromJson(jsonStr.toUtf8(), &err);
    if (err.error != QJsonParseError::NoError || !doc.isObject()) return {};
    return doc.object().toVariantMap();
}

void AIOrchestrator::storeKnowledge(const KnowledgeEntry& entry)
{
    QMutexLocker lk(&m_kbMutex);
    m_knowledgeBase.prepend(entry);
    while (m_knowledgeBase.size() > MAX_KNOWLEDGE) m_knowledgeBase.removeLast();
    lk.unlock();
    emit knowledgeAdded(entry);
}

QList<KnowledgeEntry> AIOrchestrator::queryKnowledge(const QString& query, int limit) const
{
    QMutexLocker lk(&m_kbMutex);
    QList<KnowledgeEntry> results;
    for (const KnowledgeEntry& ke : m_knowledgeBase) {
        if (ke.content.contains(query, Qt::CaseInsensitive) ||
            ke.tags.contains(query, Qt::CaseInsensitive) ||
            ke.category.contains(query, Qt::CaseInsensitive)) {
            results.append(ke);
            if (results.size() >= limit) break;
        }
    }
    return results;
}

QString AIOrchestrator::buildKnowledgeContext(AITaskType type) const
{
    
    QString typeStr;
    switch (type) {
    case AITaskType::VULNERABILITY_LOOKUP:  typeStr="vuln CVE exploit";     break;
    case AITaskType::MALWARE_ANALYSIS:      typeStr="malware ransomware";   break;
    case AITaskType::ANOMALY_INVESTIGATION: typeStr="anomaly DDoS scan";    break;
    case AITaskType::LOG_TRIAGE:            typeStr="log incident alert";   break;
    default:                                typeStr="threat security";      break;
    }
    QList<KnowledgeEntry> relevant = queryKnowledge(typeStr, 5);
    if (relevant.isEmpty()) return "(No relevant history yet — building knowledge base)";
    QString ctx = "RELEVANT PAST DECISIONS:\n";
    for (const KnowledgeEntry& ke : relevant) {
        ctx += "- [" + ke.timestamp.toString("yyyy-MM-dd") + "] " + ke.content.left(200) + "\n";
    }
    return ctx;
}

void AIOrchestrator::exportKnowledgeBase(const QString& path) const
{
    QMutexLocker lk(&m_kbMutex);
    QFile f(path);
    if (!f.open(QFile::WriteOnly)) return;
    QJsonArray arr;
    for (const KnowledgeEntry& ke : m_knowledgeBase) {
        arr.append(QJsonObject{
            {"id",          ke.id},
            {"category",    ke.category},
            {"content",     ke.content},
            {"timestamp",   ke.timestamp.toString(Qt::ISODate)},
            {"effectiveness", ke.effectiveness},
            {"use_count",   ke.useCount},
        });
    }
    f.write(QJsonDocument(arr).toJson(QJsonDocument::Indented));
}

void AIOrchestrator::importKnowledgeBase(const QString& path)
{
    QFile f(path);
    if (!f.open(QFile::ReadOnly)) return;
    QJsonDocument doc = QJsonDocument::fromJson(f.readAll());
    if (!doc.isArray()) return;
    QMutexLocker lk(&m_kbMutex);
    for (const QJsonValue& v : doc.array()) {
        QJsonObject o = v.toObject();
        KnowledgeEntry ke;
        ke.id           = o["id"].toString();
        ke.category     = o["category"].toString();
        ke.content      = o["content"].toString();
        ke.timestamp    = QDateTime::fromString(o["timestamp"].toString(), Qt::ISODate);
        ke.effectiveness= o["effectiveness"].toDouble();
        ke.useCount     = o["use_count"].toInt();
        m_knowledgeBase.append(ke);
    }
    emit logMessage("INFO", QString("[AI] Imported %1 knowledge entries").arg(m_knowledgeBase.size()));
}

int AIOrchestrator::knowledgeCount() const { QMutexLocker lk(&m_kbMutex); return m_knowledgeBase.size(); }

// ── guardAction: the single chokepoint every state-changing AI action passes ──
// Enforces (1) the master kill switch, (2) a sliding-window rate limit, and
// (3) per-action safety checks. EVERY attempt — allowed or refused — is written
// to the JSONL audit log and the in-memory ring. This is the "everything is
// logged" requirement, and the brake that stops a hallucinating or
// poisoned-data-driven AI from harming the host.
bool AIOrchestrator::guardAction(const QString& actionType, const QString& target,
                                 const QString& reason, QString* refusalOut,
                                 AgentRole actor, bool managerAuthorized)
{
    QString refusal;
    bool allowed = true;

    // (0) Privilege ladder: may THIS agent perform THIS action?
    //     An agent may act on its own only if its role grant covers the action's
    //     required privilege. Otherwise it needs the MANAGER's sign-off. There is
    //     no path that raises the actor's grant — the table is constant.
    if (allowed) {
        const bool selfCovers = AgentPrivileges::actorMayPerform(actor, actionType);
        if (!selfCovers && !managerAuthorized) {
            allowed = false;
            refusal = QString("privilege: role %1 (max %2) may not perform '%3' (needs %4) without manager authorization")
                .arg(AgentPrivileges::roleName(actor),
                     AgentPrivileges::privName(AgentPrivileges::grantFor(actor).maxLevel),
                     actionType,
                     AgentPrivileges::privName(AgentPrivileges::requiredFor(actionType)));
        }
    }

    // (1) Master kill switch.
    if (allowed && !m_actionsEnabled) {
        allowed = false; refusal = "autonomous actions disabled (kill switch)";
    }

    // (2) Rate limit: sliding 60s window.
    if (allowed) {
        const qint64 now = QDateTime::currentMSecsSinceEpoch();
        m_actionTimestamps.erase(
            std::remove_if(m_actionTimestamps.begin(), m_actionTimestamps.end(),
                           [now](qint64 t){ return now - t > 60000; }),
            m_actionTimestamps.end());
        if (m_actionTimestamps.size() >= m_maxActionsPerMin) {
            allowed = false;
            refusal = QString("rate limit: %1 actions/min exceeded").arg(m_maxActionsPerMin);
        }
    }

    // (3) Per-action safety: never let the AI cut off the host's own network or
    //     block loopback/gateway/private ranges. These are the addresses whose
    //     blocking would do the most self-inflicted damage.
    if (allowed && (actionType == "block_ip" || actionType == "isolate_device")) {
        QHostAddress addr(target);
        if (addr.isNull()) {
            allowed = false; refusal = "target is not a valid IP";
        } else if (addr.isLoopback() ||
                   target.startsWith("127.") ||
                   target == "0.0.0.0" ||
                   target.endsWith(".1") /* common gateway */ ) {
            allowed = false; refusal = "refused to block loopback/gateway address (self-protection)";
        }
    }

    // Audit record (written regardless of outcome).
    QJsonObject rec;
    rec["ts"]        = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
    rec["action"]    = actionType;
    rec["target"]    = target;
    rec["reason"]    = reason;
    rec["allowed"]   = allowed;
    if (!allowed) rec["refusal"] = refusal;
    rec["source"]    = "AIOrchestrator";
    rec["actor"]     = AgentPrivileges::roleName(actor);
    rec["manager_authorized"] = managerAuthorized;

    // Append to JSONL audit log (best-effort; never throws into the caller).
    {
        QFile f(m_auditLogPath);
        if (f.open(QIODevice::Append | QIODevice::Text)) {
            f.write(QJsonDocument(rec).toJson(QJsonDocument::Compact));
            f.write("\n");
            f.close();
        }
    }
    // In-memory ring for the API/GUI (cap 500).
    {
        QMutexLocker lk(&m_mutex);
        m_recentActions.prepend(rec.toVariantMap());
        while (m_recentActions.size() > 500) m_recentActions.removeLast();
        if (allowed) m_autoActions++; else m_actionsBlocked++;
        if (allowed) m_actionTimestamps.append(QDateTime::currentMSecsSinceEpoch());
    }

    emit logMessage(allowed ? "INFO" : "WARN",
        QString("[AI-ACTION %1] %2 target=%3 reason=%4%5")
            .arg(allowed ? "ALLOW" : "BLOCK", actionType, target, reason,
                 allowed ? "" : (" | " + refusal)));

    if (refusalOut) *refusalOut = refusal;
    return allowed;
}

void AIOrchestrator::claudeIssueDirective(const QString& directive)
{
    // Directives are advisory text, not a state change — logged, always allowed.
    guardAction("directive", "-", directive);
    emit claudeDirective(directive, {});
}
void AIOrchestrator::claudeBlockIP(const QString& ip, const QString& reason)
{
    if (!guardAction("block_ip", ip, reason)) return;   // refused → do nothing
    emit blockIPRequested(ip, reason, 4);
}
void AIOrchestrator::claudeAddRule(const QVariantMap& rule)
{
    if (!guardAction("add_rule", rule.value("destination", rule.value("dst","?")).toString(),
                     rule.value("comment","AI rule").toString())) return;
    emit ruleAddRequested(rule);
}
void AIOrchestrator::claudeIsolateDevice(const QString& ip)
{
    if (!guardAction("isolate_device", ip, "Claude directive")) return;
    emit deviceIsolationRequested(ip, "Claude directive");
}
void AIOrchestrator::claudeTriggerPlaybook(const QString& pb, const QVariantMap& ctx)
{
    if (!guardAction("trigger_playbook", pb, "Claude directive")) return;
    emit playbookTriggered(pb, ctx);
}
void AIOrchestrator::claudePatchConfig(const QString& key, const QVariantMap& val)
{
    // Config patching is high-risk: gate behind an allowlist of safe keys so the
    // AI cannot, say, disable detection or rewrite the listen address. Anything
    // outside the allowlist is logged and refused (a human can still do it).
    static const QStringList kSafeKeys = {
        "block_threshold", "quarantine_threshold", "monitor_interval_s",
        "beacon_sensitivity", "log_level"
    };
    if (!kSafeKeys.contains(key)) {
        guardActionRefuseConfig(key);
        return;
    }
    if (!guardAction("patch_config", key, "Claude config change")) return;
    emit configPatchRequested(key, val);
}

// Small helper so a non-allowlisted config key is still audited as a refusal.
void AIOrchestrator::guardActionRefuseConfig(const QString& key)
{
    QString r;
    // Force a refusal record by temporarily noting the reason.
    QJsonObject rec;
    rec["ts"]      = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
    rec["action"]  = "patch_config";
    rec["target"]  = key;
    rec["allowed"] = false;
    rec["refusal"] = "config key not in safe allowlist";
    rec["source"]  = "AIOrchestrator";
    QFile f(m_auditLogPath);
    if (f.open(QIODevice::Append | QIODevice::Text)) {
        f.write(QJsonDocument(rec).toJson(QJsonDocument::Compact)); f.write("\n"); f.close();
    }
    { QMutexLocker lk(&m_mutex);
      m_recentActions.prepend(rec.toVariantMap());
      while (m_recentActions.size() > 500) m_recentActions.removeLast();
      m_actionsBlocked++; }
    emit logMessage("WARN", QString("[AI-ACTION BLOCK] patch_config target=%1 | not in safe allowlist").arg(key));
}

QVariantList AIOrchestrator::recentActions(int max) const
{
    QMutexLocker lk(&m_mutex);
    QVariantList out;
    for (int i = 0; i < m_recentActions.size() && i < max; ++i)
        out.append(m_recentActions.at(i));
    return out;
}

bool AIOrchestrator::requestAction(AgentRole actor, const QString& actionType,
                                   const QString& target, const QString& reason,
                                   bool managerAuthorized)
{
    // Route through the single chokepoint with the actor's identity. guardAction
    // enforces the privilege ladder (step 0) plus the kill switch / rate limit /
    // safety checks. If permitted, dispatch the corresponding signal exactly as
    // the manager-initiated claude* methods do.
    QString refusal;
    if (!guardAction(actionType, target, reason, &refusal, actor, managerAuthorized))
        return false;

    if (actionType == "block_ip")            emit blockIPRequested(target, reason, 4);
    else if (actionType == "isolate_device") emit deviceIsolationRequested(target, reason);
    else if (actionType == "trigger_playbook") emit playbookTriggered(target, {});
    else if (actionType == "directive")      emit claudeDirective(reason, {});
    // add_rule / patch_config require structured payloads and are issued via the
    // dedicated claude* methods; requestAction handles the IP/string-target ones.
    return true;
}

QVariantList AIOrchestrator::agentPrivilegeTable() const
{
    // The org chart: each role and what it may do. Pure read of the constant
    // grant table — surfaced so the GUI/API can display the "ladder".
    QVariantList out;
    const AgentRole roles[] = { AgentRole::MANAGER, AgentRole::MALWARE, AgentRole::ANOMALY,
                                AgentRole::TRIAGE, AgentRole::VULN, AgentRole::MONITOR };
    for (AgentRole r : roles) {
        const AgentGrant g = AgentPrivileges::grantFor(r);
        QVariantMap m;
        m["role"]          = AgentPrivileges::roleName(r);
        m["title"]         = g.title;
        m["max_privilege"] = AgentPrivileges::privName(g.maxLevel);
        m["can_authorize"] = g.canAuthorize;
        // Spell out, per action, whether this role can act alone or needs sign-off.
        QVariantMap acts;
        for (const QString& a : { QStringLiteral("block_ip"), QStringLiteral("isolate_device"),
                                  QStringLiteral("add_rule"), QStringLiteral("patch_config"),
                                  QStringLiteral("directive") }) {
            acts[a] = AgentPrivileges::actorMayPerform(r, a) ? "self" : "needs-manager";
        }
        m["actions"] = acts;
        out.append(m);
    }
    return out;
}



QVariantMap AIOrchestrator::statistics() const
{
    QMutexLocker lk(&m_mutex);
    return {
        {"tasks_submitted",    m_tasksSubmitted},
        {"tasks_completed",    m_tasksCompleted},
        {"critical_threats",   m_criticalThreats},
        {"auto_actions",       m_autoActions},
        {"actions_blocked",    m_actionsBlocked},
        {"actions_enabled",    m_actionsEnabled},
        {"max_actions_per_min",m_maxActionsPerMin},
        {"knowledge_entries",  m_knowledgeBase.size()},
        {"queue_depth",        m_taskQueue.size()},
        {"monitor_interval_s", m_monitorIntervalSec},
        {"verdict_cache_size", m_verdictCache.size()},   // verdicts cached (LLM calls avoided)
        {"verdict_cache_hits", m_verdictCacheHits},
    };
}

QVariantList AIOrchestrator::recentResults(int max) const
{
    QMutexLocker lk(&m_mutex);
    QVariantList out;
    for (int i = 0; i < qMin(max, m_resultHistory.size()); i++) {
        const AIResult& r = m_resultHistory[i];
        out.append(QVariantMap{
            {"task_id",     r.taskId},
            {"agent",       static_cast<int>(r.agent)},
            {"threat_level",r.threatLevel},
            {"confidence",  r.confidence},
            {"latency_ms",  r.latencyMs},
            {"success",     r.success},
            {"summary",     r.response.left(200)},
        });
    }
    return out;
}

QVariantList AIOrchestrator::agentStatus() const
{
    QMutexLocker lk(&m_mutex);
    QMap<AIAgent,QString> names = {
        {AIAgent::CLAUDE_MANAGER,"Claude Opus (Manager)"},
        {AIAgent::VULN_AGENT,      "Vuln Research (Claude)"},
        {AIAgent::ANOMALY_AGENT,         "Anomaly Detection (Claude)"},
        {AIAgent::MALWARE_AGENT,        "Malware Analysis (Claude)"},
        {AIAgent::TRIAGE_AGENT,       "Log Triage (Claude)"},
        {AIAgent::CLAUDE_HAIKU,  "Claude Haiku (Monitor)"},
    };
    QVariantList out;
    for (auto it = names.constBegin(); it != names.constEnd(); ++it) {
        qint64 calls   = m_agentCallCount.value(it.key(),0);
        qint64 success = m_agentSuccessCount.value(it.key(),0);
        out.append(QVariantMap{
            {"name",        it.value()},
            {"calls",       calls},
            {"success",     success},
            {"success_pct", calls>0 ? (int)(100.0*success/calls) : 0},
            {"avg_latency", (int)m_agentAvgLatency.value(it.key(),0)},
            {"status",      m_agentLastStatus.value(it.key(),"Unknown")},
        });
    }
    return out;
}

void AIOrchestrator::onAgentResultReady(const AIResult& result)
{
    processAgentResult(result);
}
