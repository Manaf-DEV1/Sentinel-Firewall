// ============================================================================
//  SentinelFirewall v9.18
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================
#include "InlineAnalysisBroker.h"
#include "FirewallEngine.h"
#include "DownloadInspector.h"
#include "ForensicTimeline.h"
#include "XDREngine.h"
#include "PostExploitLogger.h"
#include "DepartmentManager.h"

#include <QFile>
#include <QFileInfo>
#include <QDir>
#include <QUuid>
#include <QMutexLocker>
#include <QCryptographicHash>
#include <QTimer>
#include <QtConcurrent>


InlineAnalysisBroker::InlineAnalysisBroker(QObject* parent) : QObject(parent) {}
InlineAnalysisBroker::~InlineAnalysisBroker() { stop(); }

void InlineAnalysisBroker::setFirewallEngine(FirewallEngine* fw)       { m_fw = fw; }
void InlineAnalysisBroker::setDownloadInspector(DownloadInspector* di) { m_dl = di; }
void InlineAnalysisBroker::setForensicTimeline(ForensicTimeline* t)    { m_timeline = t; }
void InlineAnalysisBroker::setXDREngine(XDREngine* x)                  { m_xdr = x; }
void InlineAnalysisBroker::setPostExploitLogger(PostExploitLogger* p)  { m_postExploit = p; }
void InlineAnalysisBroker::setDepartmentManager(DepartmentManager* d)  { m_depts = d; }

void InlineAnalysisBroker::setDefaultTimeoutMs(int ms)                  { m_defaultTimeoutMs = ms; }
void InlineAnalysisBroker::setMaxConcurrentAnalyses(int n)              { m_maxConcurrent = n; }
void InlineAnalysisBroker::setQuarantineRoot(const QString& p)          { m_quarantineRoot = p; }
void InlineAnalysisBroker::setMaxBufferBytes(qint64 b)                  { m_maxBufferBytes = b; }
void InlineAnalysisBroker::setHoldPageURL(const QString& u)             { m_holdPageURL = u; }

bool InlineAnalysisBroker::isRunning() const                            { return m_running; }


QString InlineAnalysisBroker::sourceToString(InterceptSource s) const
{
    switch (s) {
        case InterceptSource::HTTP_PROXY:     return "HTTP_PROXY";
        case InterceptSource::HTTPS_PROXY:    return "HTTPS_PROXY";
        case InterceptSource::SMTP_MILTER:    return "SMTP_MILTER";
        case InterceptSource::FTP_GATEWAY:    return "FTP_GATEWAY";
        case InterceptSource::SMB_INLINE:     return "SMB_INLINE";
        case InterceptSource::CLOUD_API:      return "CLOUD_API";
        case InterceptSource::USB_TRANSFER:   return "USB_TRANSFER";
        case InterceptSource::CUSTOM_NFQUEUE: return "CUSTOM_NFQUEUE";
        default:                                return "UNKNOWN";
    }
}


InterceptSource InlineAnalysisBroker::stringToSource(const QString& s) const
{
    QString u = s.toUpper();
    if (u == "HTTP_PROXY")     return InterceptSource::HTTP_PROXY;
    if (u == "HTTPS_PROXY")    return InterceptSource::HTTPS_PROXY;
    if (u == "SMTP_MILTER")    return InterceptSource::SMTP_MILTER;
    if (u == "FTP_GATEWAY")    return InterceptSource::FTP_GATEWAY;
    if (u == "SMB_INLINE")     return InterceptSource::SMB_INLINE;
    if (u == "CLOUD_API")      return InterceptSource::CLOUD_API;
    if (u == "USB_TRANSFER")   return InterceptSource::USB_TRANSFER;
    if (u == "CUSTOM_NFQUEUE") return InterceptSource::CUSTOM_NFQUEUE;
    return InterceptSource::UNKNOWN_SOURCE;
}


QString InlineAnalysisBroker::decisionToString(InterceptDecision d) const
{
    switch (d) {
        case InterceptDecision::ALLOW:         return "ALLOW";
        case InterceptDecision::BLOCK:         return "BLOCK";
        case InterceptDecision::QUARANTINE:    return "QUARANTINE";
        case InterceptDecision::DEFER:         return "DEFER";
        case InterceptDecision::ERROR_TIMEOUT: return "ERROR_TIMEOUT";
        case InterceptDecision::ERROR_INTERNAL:return "ERROR_INTERNAL";
        default:                                 return "PENDING";
    }
}


QString InlineAnalysisBroker::deptForUser(const QString& user) const
{
    if (!m_depts || user.isEmpty()) return QString();
    return m_depts->getDeptForUser(user);
}


QString InlineAnalysisBroker::writeContentToQuarantine(const InterceptRequest& req)
{
    QDir().mkpath(m_quarantineRoot);
    QString path = m_quarantineRoot + "/" + req.id + "_"
                     + (req.filename.isEmpty() ? "unknown" : QFileInfo(req.filename).fileName());
    QFile f(path);
    if (!f.open(QFile::WriteOnly | QFile::Truncate)) return QString();
    f.write(req.content);
    f.close();
    QFile::setPermissions(path, QFile::ReadOwner | QFile::WriteOwner);
    return path;
}


QString InlineAnalysisBroker::submitForAnalysis(const InterceptRequest& reqIn)
{
    if (!m_running) {
        emit logMessage("WARN", "[InlineBroker] Submission rejected — broker not running");
        return QString();
    }
    if (!m_dl) {
        emit logMessage("WARN", "[InlineBroker] No DownloadInspector — cannot analyze");
        return QString();
    }
    if (reqIn.contentSize > m_maxBufferBytes) {
        emit logMessage("WARN",
            QString("[InlineBroker] Buffer too large: %1 > limit %2 — pass through")
                .arg(reqIn.contentSize).arg(m_maxBufferBytes));
        return QString();
    }

    InterceptRequest req = reqIn;
    if (req.id.isEmpty()) req.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(14);
    if (!req.submittedAt.isValid()) req.submittedAt = QDateTime::currentDateTimeUtc();
    req.sourceStr = sourceToString(req.source);

    {
        QMutexLocker lk(&m_mutex);
        m_pending[req.id] = req;
        m_queue.append(req.id);
        m_totalSubmitted++;
    }

    emit submitted(req.id, req.source);
    emit logMessage("INFO",
        QString("[InlineBroker] Submitted id=%1 source=%2 file=%3 size=%4 user=%5 dest=%6")
            .arg(req.id, req.sourceStr, req.filename)
            .arg(req.contentSize).arg(req.recipientUser, req.destIP));

    // Process immediately on this thread — DO NOT defer via QTimer::singleShot.
    // The API handler calls submitForAnalysis() then waitForDecision() on the
    // same thread (the event loop thread). If we deferred processPendingQueue
    // via the event loop, it would never fire because waitForDecision blocks
    // the event loop on a QWaitCondition. Direct call ensures
    // processPendingQueue runs synchronously here, which then spawns
    // processOneRequest on a QtConcurrent worker thread (separate from the
    // event loop) — and THAT worker can wake the condition variable.
    processPendingQueue();
    return req.id;
}


void InlineAnalysisBroker::processPendingQueue()
{
    while (true) {
        QString id;
        InterceptRequest req;
        {
            QMutexLocker lk(&m_mutex);
            if (m_queue.isEmpty()) return;
            if (m_activeAnalyses >= m_maxConcurrent) return;
            id = m_queue.takeFirst();
            if (!m_pending.contains(id)) continue;
            req = m_pending[id];
            m_activeAnalyses++;
        }

        (void)QtConcurrent::run([this, req]() { processOneRequest(req); });
    }
}


void InlineAnalysisBroker::processOneRequest(InterceptRequest req)
{
    InterceptResult res = runAnalysis(req);
    {
        QMutexLocker lk(&m_mutex);
        m_decisions[res.id] = res;
        m_pending.remove(res.id);
        m_activeAnalyses--;
        m_totalAnalysisMs += res.analysisLatencyMs;
        switch (res.decision) {
            case InterceptDecision::ALLOW:      m_totalAllowed++; break;
            case InterceptDecision::BLOCK:      m_totalBlocked++; break;
            case InterceptDecision::QUARANTINE: m_totalQuarantined++; break;
            case InterceptDecision::ERROR_TIMEOUT: m_totalTimedOut++; break;
            default: break;
        }
        m_decisionCond.wakeAll();
    }

    emit decisionReady(res.id, res);
    if (res.decision == InterceptDecision::BLOCK
        || res.decision == InterceptDecision::QUARANTINE) {
        emit blocked(res.id, res);
    } else if (res.decision == InterceptDecision::ALLOW) {
        emit allowed(res.id, res);
    }
    recordDecisionToTimeline(req, res);
    forwardToXDR(req, res);
    if (res.decision == InterceptDecision::BLOCK ||
        res.decision == InterceptDecision::QUARANTINE) {
        forwardToPostExploit(req, res);
    }
    QTimer::singleShot(0, this, &InlineAnalysisBroker::processPendingQueue);
}


InterceptResult InlineAnalysisBroker::runAnalysis(const InterceptRequest& req)
{
    InterceptResult r;
    r.id = req.id;
    r.decision = InterceptDecision::PENDING;
    qint64 startMs = QDateTime::currentMSecsSinceEpoch();

    QString qpath = writeContentToQuarantine(req);
    if (qpath.isEmpty()) {
        r.decision = InterceptDecision::ERROR_INTERNAL;
        r.decisionStr = decisionToString(r.decision);
        r.reason = "Could not write content to quarantine for analysis";
        r.decidedAt = QDateTime::currentDateTimeUtc();
        r.analysisLatencyMs = QDateTime::currentMSecsSinceEpoch() - startMs;
        return r;
    }
    r.quarantinePath = qpath;

    DownloadInspector::SyncVerdict v = m_dl->analyzeBufferSync(
        req.content, req.filename, req.sourceURL, req.recipientUser,
        sourceToString(req.source), m_defaultTimeoutMs);

    r.verdict        = v.verdict;
    r.maliciousScore = v.maliciousScore;
    r.confidence     = v.confidence;
    r.reason         = v.reason;
    r.matchedRules   = v.matchedRules;
    r.enginesEngaged = v.enginesEngaged;
    r.behaviorReport = v.behaviorReport;
    r.mitreTechniques = v.mitreTechniques;

    if (v.verdict == "MALICIOUS") {
        r.decision = InterceptDecision::BLOCK;
    } else if (v.verdict == "SUSPICIOUS") {
        QString dept = deptForUser(req.recipientUser);
        if (m_depts && (dept == "OT" || dept == "FINANCE")) {
            r.decision = InterceptDecision::QUARANTINE;
            r.reason = (r.reason.isEmpty() ? "" : r.reason + " | ")
                       + QString("recipient in high-sensitivity dept '%1' — held for review").arg(dept);
        } else {
            r.decision = InterceptDecision::DEFER;
        }
    } else if (v.verdict == "BENIGN" || v.verdict == "UNKNOWN") {
        r.decision = InterceptDecision::ALLOW;
    } else if (v.verdict == "TIMEOUT") {
        r.decision = InterceptDecision::ERROR_TIMEOUT;
    } else {
        r.decision = InterceptDecision::ERROR_INTERNAL;
    }
    r.decisionStr = decisionToString(r.decision);
    r.decidedAt = QDateTime::currentDateTimeUtc();
    r.analysisLatencyMs = QDateTime::currentMSecsSinceEpoch() - startMs;

    emit logMessage(
        r.decision == InterceptDecision::BLOCK || r.decision == InterceptDecision::QUARANTINE
            ? "CRIT" : "INFO",
        QString("[InlineBroker] id=%1 decision=%2 verdict=%3 score=%4 latency=%5ms engines=%6")
            .arg(r.id, r.decisionStr, r.verdict)
            .arg(r.maliciousScore, 0, 'f', 2)
            .arg(r.analysisLatencyMs)
            .arg(r.enginesEngaged.join(",")));
    return r;
}


InterceptResult InlineAnalysisBroker::waitForDecision(const QString& id, int timeoutMs)
{
    if (timeoutMs < 0) timeoutMs = m_defaultTimeoutMs;
    QMutexLocker lk(&m_mutex);
    QDateTime deadline = QDateTime::currentDateTimeUtc().addMSecs(timeoutMs);
    while (!m_decisions.contains(id)) {
        if (!m_pending.contains(id)) {
            InterceptResult err;
            err.id = id;
            err.decision = InterceptDecision::ERROR_INTERNAL;
            err.decisionStr = decisionToString(err.decision);
            err.reason = "Request not found";
            return err;
        }
        qint64 remaining = QDateTime::currentDateTimeUtc().msecsTo(deadline);
        if (remaining <= 0) break;
        if (!m_decisionCond.wait(&m_mutex, (unsigned long)remaining)) {
            break;
        }
    }
    if (m_decisions.contains(id)) {
        return m_decisions.value(id);
    }
    {
        InterceptResult err;
        err.id = id;
        err.decision = InterceptDecision::ERROR_TIMEOUT;
        err.decisionStr = decisionToString(err.decision);
        err.reason = QString("No decision within %1ms").arg(timeoutMs);
        m_totalTimedOut++;
        m_decisions[id] = err;
        m_pending.remove(id);
        emit timedOut(id);
        return err;
    }
}


InterceptResult InlineAnalysisBroker::lookupDecision(const QString& id) const
{
    QMutexLocker lk(&m_mutex);
    return m_decisions.value(id);
}


bool InlineAnalysisBroker::isDecided(const QString& id) const
{
    QMutexLocker lk(&m_mutex);
    return m_decisions.contains(id);
}


int InlineAnalysisBroker::pendingCount() const
{
    QMutexLocker lk(&m_mutex);
    return m_pending.size();
}


QStringList InlineAnalysisBroker::pendingIds() const
{
    QMutexLocker lk(&m_mutex);
    return m_pending.keys();
}


bool InlineAnalysisBroker::cancelRequest(const QString& id)
{
    QMutexLocker lk(&m_mutex);
    if (!m_pending.contains(id)) return false;
    m_pending.remove(id);
    m_queue.removeAll(id);
    InterceptResult r;
    r.id = id;
    r.decision = InterceptDecision::BLOCK;
    r.decisionStr = decisionToString(r.decision);
    r.reason = "Cancelled — fail-closed";
    r.decidedAt = QDateTime::currentDateTimeUtc();
    m_decisions[id] = r;
    m_decisionCond.wakeAll();
    return true;
}


void InlineAnalysisBroker::recordDecisionToTimeline(const InterceptRequest& req,
                                                    const InterceptResult& res)
{
    if (!m_timeline) return;
    QHash<QString, QString> meta;
    meta["source"]            = req.sourceStr;
    meta["source_ip"]         = req.sourceIP;
    meta["dest_ip"]           = req.destIP;
    meta["filename"]          = req.filename;
    meta["mime"]              = req.mimeType;
    meta["source_url"]        = req.sourceURL;
    meta["recipient_user"]    = req.recipientUser;
    meta["sender_email"]      = req.senderEmail;
    meta["verdict"]           = res.verdict;
    meta["decision"]          = res.decisionStr;
    meta["score"]             = QString::number(res.maliciousScore, 'f', 3);
    meta["confidence"]        = QString::number(res.confidence, 'f', 3);
    meta["latency_ms"]        = QString::number(res.analysisLatencyMs);
    meta["engines"]           = res.enginesEngaged.join(",");
    QString severity = (res.decision == InterceptDecision::BLOCK
                         || res.decision == InterceptDecision::QUARANTINE) ? "HIGH" : "INFO";
    m_timeline->recordEvent("InlineAnalysisBroker", "inline_decision", severity,
        req.recipientUser.isEmpty() ? "system" : req.recipientUser,
        req.filename.isEmpty() ? req.sourceURL : req.filename,
        QString("%1 (%2) for %3 via %4")
            .arg(res.decisionStr, res.verdict, req.filename, req.sourceStr),
        meta);
}


void InlineAnalysisBroker::forwardToXDR(const InterceptRequest& req,
                                        const InterceptResult& res)
{
    if (!m_xdr) return;
    if (res.decision == InterceptDecision::ALLOW) return;
    XDREvent e;
    e.id = "ilb-" + res.id;
    e.sourceEngine = "InlineAnalysisBroker";
    e.eventType    = "inline_block";
    e.severity     = (res.decision == InterceptDecision::BLOCK
                       || res.decision == InterceptDecision::QUARANTINE) ? "HIGH" : "MEDIUM";
    e.srcIp        = req.sourceIP;
    e.dstIp        = req.destIP;
    e.user         = req.recipientUser;
    e.hostname     = req.destIP;
    e.domain       = req.senderHostname;
    e.mitreTechniques = res.mitreTechniques;
    e.phase = KillChainPhase::INITIAL_ACCESS;
    e.description = QString("Inline %1 of %2 (%3) via %4 — verdict %5")
        .arg(res.decisionStr, req.filename, req.sourceURL,
              req.sourceStr, res.verdict);
    e.ts = res.decidedAt;
    m_xdr->ingestStructuredEvent(e);
}


void InlineAnalysisBroker::forwardToPostExploit(const InterceptRequest& req,
                                                const InterceptResult& res)
{
    if (!m_postExploit) return;
    PostExploitFinding pe;
    pe.id = "ilb-" + res.id;
    pe.title = QString("Inline %1: %2 (from %3)")
        .arg(res.decisionStr, req.filename, req.sourceStr);
    pe.severity = (res.decision == InterceptDecision::BLOCK) ? "CRITICAL" : "HIGH";
    pe.phase = "Delivery";
    pe.affectedComponent = req.recipientUser.isEmpty() ? req.destIP : req.recipientUser;
    pe.attackChain = QString(
        "Inline interceptor at %1 caught file '%2' destined for user '%3'. "
        "Analysis pipeline returned %4 with confidence %5. "
        "File never reached the user. Decision: %6.")
        .arg(req.sourceStr, req.filename, req.recipientUser, res.verdict)
        .arg(res.confidence, 0, 'f', 2)
        .arg(res.decisionStr);
    pe.postExploitProof = QString(
        "source_url=%1 source_ip=%2 sha256_intercepted=%3 engines=%4 score=%5")
        .arg(req.sourceURL, req.sourceIP)
        .arg(QString::fromUtf8(
            QCryptographicHash::hash(req.content, QCryptographicHash::Sha256).toHex()))
        .arg(res.enginesEngaged.join(","))
        .arg(res.maliciousScore, 0, 'f', 3);
    pe.recommendedFix = QString(
        "Add source URL '%1' to DNSFirewall blocklist; "
        "scan all prior emails from sender; "
        "notify user '%2' that an inbound was blocked; "
        "review forensic copy at %3")
        .arg(req.sourceURL, req.recipientUser, res.quarantinePath);
    pe.discoveredBy = "InlineAnalysisBroker";
    pe.iocs = QStringList()
        << ("source_ip:" + req.sourceIP)
        << ("filename:" + req.filename)
        << ("url:" + req.sourceURL);
    if (!req.senderEmail.isEmpty()) pe.iocs.append("sender:" + req.senderEmail);
    pe.discoveredAt = res.decidedAt;
    pe.mitreTactics = QStringList() << "Initial Access" << "Delivery";
    pe.mitreTechniques = res.mitreTechniques;
    m_postExploit->recordFinding(pe);
}


void InlineAnalysisBroker::start()
{
    if (m_running) return;
    m_running = true;
    QDir().mkpath(m_quarantineRoot);
    emit logMessage("INFO",
        QString("[InlineBroker] Started — quarantine_root=%1 timeout=%2ms max_concurrent=%3 max_buffer=%4MB")
            .arg(m_quarantineRoot).arg(m_defaultTimeoutMs).arg(m_maxConcurrent)
            .arg(m_maxBufferBytes / (1024 * 1024)));
}


void InlineAnalysisBroker::stop()
{
    if (!m_running) return;
    m_running = false;
    QMutexLocker lk(&m_mutex);
    for (const QString& id : m_pending.keys()) {
        InterceptResult r;
        r.id = id;
        r.decision = InterceptDecision::BLOCK;
        r.decisionStr = decisionToString(r.decision);
        r.reason = "Broker stopped — fail-closed";
        m_decisions[id] = r;
    }
    m_pending.clear();
    m_queue.clear();
    m_decisionCond.wakeAll();
}


QVariantMap InlineAnalysisBroker::stats() const
{
    QMutexLocker lk(&m_mutex);
    QVariantMap m;
    m["total_submitted"]   = (qulonglong)m_totalSubmitted;
    m["total_allowed"]     = (qulonglong)m_totalAllowed;
    m["total_blocked"]     = (qulonglong)m_totalBlocked;
    m["total_quarantined"] = (qulonglong)m_totalQuarantined;
    m["total_timed_out"]   = (qulonglong)m_totalTimedOut;
    m["pending"]           = m_pending.size();
    m["active_analyses"]   = m_activeAnalyses;
    m["max_concurrent"]    = m_maxConcurrent;
    m["default_timeout_ms"] = m_defaultTimeoutMs;
    m["max_buffer_mb"]     = (qulonglong)(m_maxBufferBytes / (1024 * 1024));
    m["quarantine_root"]   = m_quarantineRoot;
    if (m_totalAllowed + m_totalBlocked + m_totalQuarantined > 0) {
        m["avg_analysis_ms"] = (double)m_totalAnalysisMs /
            (m_totalAllowed + m_totalBlocked + m_totalQuarantined);
    }
    return m;
}
