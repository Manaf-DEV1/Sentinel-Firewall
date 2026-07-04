// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#include "SOAREngine.h"
#include <QUuid>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QMutexLocker>
#include <QThread>
#include <QtConcurrent>

SOAREngine::SOAREngine(QObject* parent) : QObject(parent)
{
    loadBuiltinPlaybooks();
}

void SOAREngine::loadBuiltinPlaybooks()
{
    
    {
        Playbook pb;
        pb.name = "ransomware_response";
        pb.description = "Immediate containment for ransomware-infected device";
        pb.severity = 4;
        pb.steps = {
            {"isolate_device",  {{"reason","Ransomware containment"}}, 0, true},
            {"block_ip",        {{"direction","both"}},                 0, true},
            {"send_alert",      {{"priority","P1"},{"channel","all"}},  0, true},
            {"notify_siem",     {{"severity","CRITICAL"}},              0, false},
            {"capture_memory",  {},                                    500, false},
            {"run_scan",        {{"type","full_forensic"}},           1000, false},
            {"notify_ai",       {{"agent","gemini"},{"task","malware_analysis"}}, 0, true},
        };
        m_playbooks[pb.name] = pb;
    }

    {
        Playbook pb;
        pb.name = "malware_detected";
        pb.description = "Contain and analyze detected malware";
        pb.severity = 4;
        pb.steps = {
            {"quarantine_process", {}, 0, true},
            {"block_ip",   {{"direction","outbound"}}, 0, true},
            {"send_alert", {{"priority","P1"}},         0, true},
            {"run_scan",   {{"type","av_full"}},        0, false},
            {"notify_ai",  {{"agent","gemini"},{"task","malware_analysis"}}, 0, true},
        };
        m_playbooks[pb.name] = pb;
    }

    {
        Playbook pb;
        pb.name = "c2_beacon_response";
        pb.description = "Block C2 communication and investigate source device";
        pb.severity = 4;
        pb.steps = {
            {"block_ip",        {{"direction","both"},{"target","remote"}}, 0, true},
            {"isolate_device",  {{"reason","C2 beacon detected"}},          0, true},
            {"send_alert",      {{"priority","P1"}},                         0, true},
            {"notify_ai",       {{"agent","gpt4o"},{"task","anomaly"}},      0, true},
            {"notify_siem",     {{"severity","CRITICAL"}},                   0, false},
        };
        m_playbooks[pb.name] = pb;
    }

    {
        Playbook pb;
        pb.name = "credential_dump";
        pb.description = "Respond to credential dumping attack";
        pb.severity = 4;
        pb.steps = {
            {"send_alert",         {{"priority","P1"},{"channel","security_team"}}, 0, true},
            {"notify_siem",        {{"severity","CRITICAL"}}, 0, true},
            {"force_password_reset",{},                      0, false},
            {"invalidate_sessions", {},                       0, false},
            {"isolate_device",     {{"reason","Credential dump detected"}}, 0, true},
            {"notify_ai",          {{"agent","claude"},{"task","incident_response"}}, 0, true},
        };
        m_playbooks[pb.name] = pb;
    }

    {
        Playbook pb;
        pb.name = "port_scan_response";
        pb.description = "Handle detected network port scanning";
        pb.severity = 2;
        pb.steps = {
            {"rate_limit_ip",  {{"pps",10}},             0, true},
            {"send_alert",     {{"priority","P3"}},        0, true},
            {"notify_siem",    {{"severity","MEDIUM"}},    0, false},
            {"notify_ai",      {{"agent","gpt4o"}},        0, false},
        };
        m_playbooks[pb.name] = pb;
    }

    {
        Playbook pb;
        pb.name = "ddos_mitigation";
        pb.description = "Mitigate volumetric DDoS attack";
        pb.severity = 3;
        pb.steps = {
            {"enable_rate_limiting",{{"pps",100}},          0, true},
            {"block_ip",            {{"direction","inbound"}},0, true},
            {"send_alert",          {{"priority","P2"}},     0, true},
            {"notify_siem",         {{"severity","HIGH"}},   0, false},
            {"enable_scrubbing",    {},                      0, false},
        };
        m_playbooks[pb.name] = pb;
    }

    {
        Playbook pb;
        pb.name = "ueba_high_risk";
        pb.description = "Respond to behavioral anomaly high-risk entity";
        pb.severity = 3;
        pb.steps = {
            {"send_alert",    {{"priority","P2"},{"channel","security_team"}}, 0, true},
            {"notify_siem",   {{"severity","HIGH"}}, 0, true},
            {"enable_monitoring",{{"level","enhanced"}},0, false},
            {"notify_ai",     {{"agent","claude"},{"task","threat_analysis"}},0, true},
        };
        m_playbooks[pb.name] = pb;
    }

    {
        Playbook pb;
        pb.name = "critical_threat";
        pb.description = "Generic critical threat response";
        pb.severity = 4;
        pb.steps = {
            {"send_alert",  {{"priority","P1"},{"channel","all"}}, 0, true},
            {"block_ip",    {},                                     0, false},
            {"notify_siem", {{"severity","CRITICAL"}},             0, true},
            {"notify_ai",   {{"agent","claude"},{"task","threat_analysis"}},0,true},
        };
        m_playbooks[pb.name] = pb;
    }

    emit logMessage("INFO", QString("[SOAR] %1 built-in playbooks loaded").arg(m_playbooks.size()));
}

void SOAREngine::triggerPlaybook(const QString& name, const QVariantMap& ctx)
{
    QMutexLocker lk(&m_mutex);
    if (!m_playbooks.contains(name)) {
        lk.unlock();
        emit logMessage("WARN", "[SOAR] Unknown playbook: " + name);
        return;
    }
    Playbook pb = m_playbooks[name];
    lk.unlock();

    (void)QtConcurrent::run([this, pb, ctx]() mutable {
        executePlaybook(pb, ctx);
    });
}

void SOAREngine::executePlaybook(Playbook& pb, const QVariantMap& ctx)
{
    QString execId = QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
    PlaybookExecution exec;
    exec.executionId  = execId;
    exec.playbookName = pb.name;
    exec.startTime    = QDateTime::currentDateTime();
    exec.context      = ctx;

    emit playbookStarted(pb.name, execId);
    emit logMessage("INFO", QString("[SOAR] Playbook '%1' started (exec: %2)")
                    .arg(pb.name, execId));

    for (const PlaybookStep& step : pb.steps) {
        if (step.delayMs > 0) QThread::msleep(step.delayMs);
        executeStep(step, ctx, exec);
    }

    exec.endTime  = QDateTime::currentDateTime();
    exec.success  = exec.errors.isEmpty();

    {
        QMutexLocker lk(&m_mutex);
        m_playbooks[pb.name].runCount++;
        m_playbooks[pb.name].lastRun = exec.startTime;
        m_executions.prepend(exec);
        while (m_executions.size() > MAX_EXEC_HISTORY) m_executions.removeLast();
        m_totalRuns++;
        if (exec.success) m_totalSuccess++;
    }

    emit playbookCompleted(exec);
    emit logMessage(exec.success ? "INFO" : "WARN",
                    QString("[SOAR] Playbook '%1' %2 in %3ms (%4 steps)")
                    .arg(pb.name, exec.success ? "succeeded" : "completed with errors")
                    .arg(exec.startTime.msecsTo(exec.endTime))
                    .arg(exec.completedSteps.size()));
}

void SOAREngine::executeStep(const PlaybookStep& step, const QVariantMap& ctx,
                              PlaybookExecution& exec)
{
    
    QVariantMap params = step.params;
    if (ctx.contains("ip") && !params.contains("ip"))
        params["ip"] = ctx["ip"];
    if (ctx.contains("device_ip") && !params.contains("device_ip"))
        params["device_ip"] = ctx["device_ip"];

    QMutexLocker lk(&m_mutex);
    bool hasHandler = m_handlers.contains(step.action);
    ActionHandler handler;
    if (hasHandler) handler = m_handlers[step.action];
    lk.unlock();

    if (hasHandler) {
        try {
            handler(step.action, params, ctx);
            exec.completedSteps.append(step.action);
            emit actionExecuted(step.action, {{"status","ok"},{"action",step.action}});
        } catch (const std::exception& e) {
            QString err = QString("Step '%1' failed: %2").arg(step.action, e.what());
            exec.errors.append(err);
            emit logMessage("WARN", "[SOAR] " + err);
        }
    } else {
        
        emit logMessage("DEBUG",
                        QString("[SOAR] Unhandled action '%1' (no handler registered)").arg(step.action));
        exec.completedSteps.append(step.action + "(unhandled)");
    }
}

void SOAREngine::registerActionHandler(const QString& action, ActionHandler handler)
{
    QMutexLocker lk(&m_mutex);
    m_handlers[action] = handler;
}

void SOAREngine::addPlaybook(const Playbook& pb)
{
    QMutexLocker lk(&m_mutex);
    m_playbooks[pb.name] = pb;
    emit logMessage("INFO", "[SOAR] Playbook added: " + pb.name);
}

bool SOAREngine::loadPlaybooksFromFile(const QString& path)
{
    QFile f(path);
    if (!f.open(QFile::ReadOnly)) return false;
    QJsonDocument doc = QJsonDocument::fromJson(f.readAll());
    if (!doc.isArray()) return false;

    QMutexLocker lk(&m_mutex);
    for (const QJsonValue& v : doc.array()) {
        QJsonObject o = v.toObject();
        Playbook pb;
        pb.name        = o["name"].toString();
        pb.description = o["description"].toString();
        pb.severity    = o["severity"].toInt(3);
        pb.enabled     = o["enabled"].toBool(true);
        for (const QJsonValue& sv : o["steps"].toArray()) {
            PlaybookStep step;
            step.action  = sv["action"].toString();
            step.params  = sv["params"].toObject().toVariantMap();
            step.delayMs = sv["delay_ms"].toInt(0);
            step.required= sv["required"].toBool(true);
            pb.steps.append(step);
        }
        if (!pb.name.isEmpty()) m_playbooks[pb.name] = pb;
    }
    emit logMessage("INFO", QString("[SOAR] Loaded %1 playbooks from %2")
                    .arg(m_playbooks.size()).arg(path));
    return true;
}

void SOAREngine::savePlaybooksToFile(const QString& path) const
{
    QMutexLocker lk(&m_mutex);
    QJsonArray arr;
    for (const Playbook& pb : m_playbooks) {
        QJsonArray steps;
        for (const PlaybookStep& s : pb.steps)
            steps.append(QJsonObject{
                {"action",   s.action},
                {"params",   QJsonObject::fromVariantMap(s.params)},
                {"delay_ms", s.delayMs},
                {"required", s.required}
            });
        arr.append(QJsonObject{
            {"name",        pb.name},
            {"description", pb.description},
            {"severity",    pb.severity},
            {"enabled",     pb.enabled},
            {"run_count",   pb.runCount},
            {"steps",       steps},
        });
    }
    QFile f(path);
    if (f.open(QFile::WriteOnly))
        f.write(QJsonDocument(arr).toJson(QJsonDocument::Indented));
}

QList<Playbook> SOAREngine::allPlaybooks() const
{
    QMutexLocker lk(&m_mutex);
    return m_playbooks.values();
}

QList<PlaybookExecution> SOAREngine::recentExecutions(int max) const
{
    QMutexLocker lk(&m_mutex);
    return m_executions.mid(0, max);
}

QVariantMap SOAREngine::statistics() const
{
    QMutexLocker lk(&m_mutex);
    return {
        {"total_playbooks",  (int)m_playbooks.size()},
        {"total_runs",       m_totalRuns},
        {"total_success",    m_totalSuccess},
        {"registered_actions",(int)m_handlers.size()},
        {"execution_history",(int)m_executions.size()},
    };
}
