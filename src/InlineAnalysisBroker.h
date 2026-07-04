// ============================================================================
//  SentinelFirewall v9.18
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
//
//  InlineAnalysisBroker — the unified entry point for any traffic
//  interceptor that wants to HOLD a file/message in flight while the
//  Sentinel analysis pipeline produces a verdict.
//
//  Callers: ICAP/Squid HTTP proxy, Postfix milter, SMB inline gateway,
//           FTP gateway, custom NFQUEUE handler.
//
//  Workflow:
//    1. Interceptor catches an in-flight transfer
//    2. Interceptor calls broker.submitForAnalysis(bytes, metadata)
//       which RETURNS IMMEDIATELY with a request_id and a "PENDING"
//       decision. The interceptor blocks the transfer (or defers
//       the SMTP response) waiting for the decision.
//    3. Broker hands the bytes to DownloadInspector.analyzeBufferSync()
//       which runs the full engine pipeline.
//    4. When the verdict is ready, broker emits decisionReady(id, decision).
//    5. Interceptor sees decisionReady, releases or blocks accordingly.
//
//  For synchronous callers (Postfix milter wants a yes/no quickly):
//    waitForDecision(id, timeoutMs) blocks until verdict or timeout.
// ============================================================================
#pragma once
#include <QObject>
#include <QString>
#include <QStringList>
#include <QHash>
#include <QSet>
#include <QMutex>
#include <QWaitCondition>
#include <QDateTime>
#include <QVariantMap>
#include <QByteArray>

class FirewallEngine;
class DownloadInspector;
class ForensicTimeline;
class XDREngine;
class PostExploitLogger;
class DepartmentManager;

enum class InterceptSource {
    UNKNOWN_SOURCE,
    HTTP_PROXY,
    HTTPS_PROXY,
    SMTP_MILTER,
    FTP_GATEWAY,
    SMB_INLINE,
    CLOUD_API,
    USB_TRANSFER,
    CUSTOM_NFQUEUE
};

enum class InterceptDecision {
    PENDING,
    ALLOW,
    BLOCK,
    QUARANTINE,
    DEFER,
    ERROR_TIMEOUT,
    ERROR_INTERNAL
};

struct InterceptRequest {
    QString id;
    InterceptSource source = InterceptSource::UNKNOWN_SOURCE;
    QString sourceStr;
    QString sourceIP;
    QString destIP;
    QString destPort;
    QString protocol;
    QString filename;
    QString mimeType;
    QString sourceURL;
    QString recipientUser;
    QString recipientDept;
    QString senderEmail;
    QString messageId;
    QString senderHostname;
    QByteArray content;
    qint64    contentSize = 0;
    QHash<QString, QString> metadata;
    QDateTime submittedAt;
};

struct InterceptResult {
    QString id;
    InterceptDecision decision = InterceptDecision::PENDING;
    QString decisionStr;
    QString verdict;
    double  maliciousScore = 0.0;
    double  confidence = 0.0;
    QString reason;
    QStringList matchedRules;
    QStringList enginesEngaged;
    QStringList mitreTechniques;
    QString     quarantinePath;
    qint64      analysisLatencyMs = 0;
    QDateTime   decidedAt;
    QVariantMap behaviorReport;   // imports/exports/IOCs/sandbox detail for GUI+API
};

class InlineAnalysisBroker : public QObject {
    Q_OBJECT
public:
    explicit InlineAnalysisBroker(QObject* parent = nullptr);
    ~InlineAnalysisBroker();

    void setFirewallEngine(FirewallEngine* fw);
    void setDownloadInspector(DownloadInspector* di);
    void setForensicTimeline(ForensicTimeline* t);
    void setXDREngine(XDREngine* x);
    void setPostExploitLogger(PostExploitLogger* p);
    void setDepartmentManager(DepartmentManager* d);

    void setDefaultTimeoutMs(int ms);
    void setMaxConcurrentAnalyses(int n);
    void setQuarantineRoot(const QString& path);
    void setMaxBufferBytes(qint64 b);
    void setHoldPageURL(const QString& url);

    void start();
    void stop();
    bool isRunning() const;

    QString submitForAnalysis(const InterceptRequest& req);
    InterceptResult waitForDecision(const QString& id, int timeoutMs = -1);
    InterceptResult lookupDecision(const QString& id) const;
    bool   isDecided(const QString& id) const;
    int    pendingCount() const;
    QStringList pendingIds() const;
    bool   cancelRequest(const QString& id);

    QString sourceToString(InterceptSource s) const;
    InterceptSource stringToSource(const QString& s) const;
    QString decisionToString(InterceptDecision d) const;

    QVariantMap stats() const;

signals:
    void logMessage(const QString& level, const QString& msg);
    void submitted(const QString& id, InterceptSource source);
    void decisionReady(const QString& id, const InterceptResult& result);
    void blocked(const QString& id, const InterceptResult& result);
    void allowed(const QString& id, const InterceptResult& result);
    void timedOut(const QString& id);

private slots:
    void processPendingQueue();

private:
    InterceptResult runAnalysis(const InterceptRequest& req);
    void   processOneRequest(InterceptRequest req);
    QString writeContentToQuarantine(const InterceptRequest& req);
    void   recordDecisionToTimeline(const InterceptRequest& req,
                                       const InterceptResult& res);
    void   forwardToXDR(const InterceptRequest& req, const InterceptResult& res);
    void   forwardToPostExploit(const InterceptRequest& req, const InterceptResult& res);
    QString deptForUser(const QString& user) const;

    bool   m_running = false;
    int    m_defaultTimeoutMs = 90000;  // raised: full 6-engine pipeline (decompiler+sandbox) needs headroom
    int    m_maxConcurrent = 8;
    qint64 m_maxBufferBytes = 300 * 1024 * 1024;   // installers (Chrome .deb ~125MB) must fit
    QString m_quarantineRoot = "/var/lib/sentinel/quarantine/inline";
    QString m_holdPageURL = "/sentinel/holding";

    FirewallEngine*     m_fw = nullptr;
    DownloadInspector*  m_dl = nullptr;
    ForensicTimeline*   m_timeline = nullptr;
    XDREngine*          m_xdr = nullptr;
    PostExploitLogger*  m_postExploit = nullptr;
    DepartmentManager*  m_depts = nullptr;

    mutable QMutex m_mutex;
    QWaitCondition m_decisionCond;
    QHash<QString, InterceptRequest>  m_pending;
    QHash<QString, InterceptResult>   m_decisions;
    QList<QString> m_queue;
    int  m_activeAnalyses = 0;

    qint64 m_totalSubmitted = 0;
    qint64 m_totalAllowed = 0;
    qint64 m_totalBlocked = 0;
    qint64 m_totalQuarantined = 0;
    qint64 m_totalTimedOut = 0;
    qint64 m_totalAnalysisMs = 0;
};
