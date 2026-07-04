#pragma once
#include <QAtomicInt>
#include <QObject>
#include <QString>
#include <QStringList>
#include <QHash>
#include <QSet>
#include <QMutex>
#include <QSemaphore>
#include <QThreadPool>
#include <QTimer>
#include <QDateTime>
#include <QVariantMap>
#include <QList>
#include <QFileSystemWatcher>

// Full include (not a forward declaration) because BehavioralSignatureEngine
// and BehavioralVerdict are held by VALUE as members below.
#include "BehavioralSignatureEngine.h"

class FirewallEngine;
class SandboxDetonator;
class IDAEngine;
class PolymorphicAnalyzer;
class AICodeContextAnalyzer;
class AntiVirus;
class AutoIsolation;
class ForensicTimeline;
class PostExploitLogger;
class RuleEngine;
class DNSFirewall;
class BeaconDetector;

enum class DownloadVerdict {
    PENDING, ALLOWED, MONITOR, QUARANTINED, BLOCKED, MALICIOUS_AUTO_REMOVED
};

enum class DownloadSource {
    UNKNOWN, BROWSER_DOWNLOAD, EMAIL_ATTACHMENT, P2P, USB_INSERT, NETWORK_SHARE, MANUAL_DROP
};

struct InspectedDownload {
    QString id;
    QString filePath;
    QString originalPath;        // pre-quarantine location, for release-if-clean
    bool    heldOnDownload = false;  // was this instantly quarantined on detection?
    QString fileName;
    QString sha256;
    QString sha1;
    qint64  fileSizeBytes = 0;
    QString mimeType;
    QString sourceUrl;
    QString sourceIp;
    QString sourceProcess;
    DownloadSource source = DownloadSource::UNKNOWN;
    QString downloadingUser;
    QStringList extractedIPs;
    QStringList extractedDomains;
    QStringList extractedURLs;
    QStringList extractedRegistryKeys;
    QStringList extractedFilePaths;
    QStringList extractedYARARules;
    QStringList engineFindings;   // per-engine "what each engine found" (GUI/API)
    QStringList mitreTactics;
    QStringList mitreTechniques;
    QString  family;
    QString  packerEngine;
    QString  cryptoFamily;
    double   maliciousScore = 0.0;
    double   aiPresenceScore = 0.0;
    double   malwareContextScore = 0.0;
    double   combinedAISuspicionScore = 0.0;
    QString  classification;
    DownloadVerdict verdict = DownloadVerdict::PENDING;
    QString  verdictReason;
    bool     blockedFromExecution = false;
    // ── Claude final-arbiter outcome (the last word on suspicious files) ──
    bool     aiArbiterReached   = false;   // Claude answered for this file
    bool     aiArbiterMalicious = false;   // Claude's verdict
    int      aiThreatLevel      = 0;       // 0–10
    QString  aiReasoning;                  // Claude's explanation (shown in GUI/API)
    bool     iocsAddedToFirewall = false;
    int      iocsBlocked = 0;
    QString  quarantinePath;
    bool     restoredFromCheckpoint = false;
    qint64   pipelineDurationMs = 0;
    qint64   sandboxDurationMs = 0;
    qint64   idaDurationMs = 0;
    qint64   aiAnalysisDurationMs = 0;
    QDateTime detectedAt;
    QDateTime verdictAt;
};

struct InspectorPolicy {
    qint64  maxFileSizeBytes = 200 * 1024 * 1024;
    QSet<QString> watchedDirectories;
    QSet<QString> watchedExtensions;
    QSet<QString> trustedSigners;
    QSet<QString> trustedHashes;
    bool    autoBlockMaliciousScore = true;
    double  blockThreshold = 0.65;
    double  quarantineThreshold = 0.40;
    bool    autoExtractIOCs = true;
    bool    autoBlockIOCs = true;
    bool    deleteMaliciousFile = true;
    bool    notifyOnVerdict = true;
    int     pipelineTimeoutSec = 60;
    bool    enabled = true;
    // Instant-quarantine: when true, a newly-completed download is moved to a
    // holding quarantine the moment it's detected (before analysis), then
    // analyzed in the background and RELEASED back to its original location if
    // it turns out clean. Mirrors how endpoint AV behaves — the file is secured
    // immediately rather than after the (slow) analysis pipeline finishes.
    bool    quarantineOnDownload = true;
};

class DownloadInspector : public QObject {
    Q_OBJECT
public:
    struct SyncVerdict {
        QString verdict;
        double  maliciousScore = 0.0;
        double  confidence = 0.0;
        QString reason;
        QStringList matchedRules;
        QStringList enginesEngaged;
        // One concise, attributed line per engine describing WHAT it found
        // (e.g. "AntiVirus: MATCH Heuristic.PackedExecutable", "Sandbox: 2 net,
        // process-hollowing"). Surfaced to the log, the API, and the AI context.
        QStringList engineFindings;
        QStringList mitreTechniques;
        qint64      analysisLatencyMs = 0;
        QString     tempFilePath;
        bool        overBudget = false;   // exceeded soft time budget but still ran all engines
        // Behavioral / static detail surfaced to the API + GUI (imports, exports,
        // suspicious APIs, IOCs, sandbox observations). Populated from the IDA /
        // decompiler / sandbox results that already run — previously dropped.
        QVariantMap behaviorReport;
        // ── Final-arbiter (Claude) outcome for this analysis ──
        bool        aiReached    = false;  // did Claude actually answer?
        bool        aiMalicious  = false;  // Claude's verdict (only if aiReached)
        int         aiThreatLevel = 0;     // 0–10
        QString     aiReasoning;           // why Claude decided that
    };

    SyncVerdict analyzeBufferSync(const QByteArray& content,
                                     const QString& filename,
                                     const QString& sourceURL,
                                     const QString& recipientUser,
                                     const QString& sourceTag,
                                     int timeoutMs = 30000,
                                     int recursionDepth = 0,
                                     // staticOnly: skip the slow sandbox + decompiler
                                     // (used for per-entry archive scans, where the
                                     // fast static stages — signatures, heuristics,
                                     // IDA, polymorphic — already catch the content).
                                     bool staticOnly = false);

    explicit DownloadInspector(QObject* parent = nullptr);
    ~DownloadInspector();

    void setFirewallEngine(FirewallEngine* fw);
    void setSandboxDetonator(SandboxDetonator* s);
    void setIDAEngine(IDAEngine* ida);
    void setPolymorphicAnalyzer(PolymorphicAnalyzer* p);
    void setAICodeContextAnalyzer(AICodeContextAnalyzer* a);
    void setAIOrchestrator(class AIOrchestrator* o) { m_orchestrator = o; }
    void setAntiVirus(AntiVirus* av);
    void setDecompilerEngine(class DecompilerEngine* d);
    void setAutoIsolation(AutoIsolation* ai);
    void setForensicTimeline(ForensicTimeline* t);
    void setPostExploitLogger(PostExploitLogger* p);
    void setRuleEngine(RuleEngine* r);
    void setDNSFirewall(DNSFirewall* d);
    void setBeaconDetector(BeaconDetector* b);

    void setPolicy(const InspectorPolicy& p);
    InspectorPolicy policy() const;

    void start();
    void stop();
    bool isRunning() const;

    InspectedDownload submitFile(const QString& filePath, DownloadSource source = DownloadSource::MANUAL_DROP,
                                  const QString& sourceUrl = "", const QString& sourceIp = "");
    bool releaseQuarantined(const QString& downloadId);
    bool deleteFromQuarantine(const QString& downloadId);

    QList<InspectedDownload> recentDownloads(int limit = 100) const;
    QList<InspectedDownload> blockedDownloads(int limit = 100) const;
    InspectedDownload findById(const QString& id) const;

    QVariantMap stats() const;

signals:
    void logMessage(const QString& level, const QString& msg);
    void downloadDetected(const InspectedDownload& d);
    void verdictReached(const InspectedDownload& d);
    void maliciousFound(const InspectedDownload& d);
    void iocsExtracted(const QStringList& ips, const QStringList& domains, const QStringList& urls);

private slots:
    void onDirectoryChanged(const QString& path);
    void onScanTimer();

private:
    void recoverOrphanedHolds();   // restore files stranded by a prior crash
    bool releaseHeldFile(InspectedDownload& d);   // hold → original location
    static bool isCompressedContainer(const QString& fileName, const QByteArray& head);
    void   scanDirectory(const QString& dir);
    bool   isFileFinishedDownloading(const QString& path);
    bool   shouldInspect(const QString& path) const;
    QByteArray tryDecodeLayers(const QByteArray& input, int maxDepth) const;
    // Extracts a (non-encrypted) archive to destDir for per-entry analysis.
    // Returns the extracted file paths (capped at maxEntries / maxBytes, with
    // path-traversal + zip-bomb guards). Empty if it couldn't be read.
    QStringList extractArchiveEntries(const QString& archivePath, const QString& destDir,
                                      int maxEntries, qint64 maxBytes) const;
    bool   isTrustedHash(const QString& sha256) const;
    QString computeSHA256(const QString& path) const;
    QString computeSHA1(const QString& path) const;
    QString detectMimeType(const QString& path) const;
    DownloadSource inferSource(const QString& path) const;
    QString findSourceUrl(const QString& path) const;
    void   runPipeline(InspectedDownload& d);
    void   extractIOCsFromAnalysis(InspectedDownload& d);
    void   applyVerdict(InspectedDownload& d);
    void   blockIOCsAtFirewall(InspectedDownload& d);
    void   quarantineFile(InspectedDownload& d);
    void   reportToPostExploit(const InspectedDownload& d);
    void   recordToTimeline(const InspectedDownload& d);

    bool m_running = false;
    QAtomicInt m_scanInFlight{0};   // 1 while a directory scan runs on a worker thread
    InspectorPolicy m_policy;
    QFileSystemWatcher* m_watcher = nullptr;
    QTimer* m_periodicScanner = nullptr;

    FirewallEngine*           m_fw = nullptr;
    SandboxDetonator*         m_sandbox = nullptr;
    IDAEngine*                m_ida = nullptr;
    PolymorphicAnalyzer*      m_poly = nullptr;
    AICodeContextAnalyzer*    m_aiCodeCtx = nullptr;
    class AIOrchestrator*     m_orchestrator = nullptr;

    // Behavioral-invariant technique matcher (anti-polymorphism). Owned by
    // value — it's a stateless catalog matcher, no Qt object needed.
    BehavioralSignatureEngine m_behavioral;
    BehavioralVerdict         m_lastBehavioral;  // last result, for the behavior report
    AntiVirus*                m_av = nullptr;
    DecompilerEngine*         m_decompiler = nullptr;
    AutoIsolation*            m_isolation = nullptr;
    ForensicTimeline*         m_timeline = nullptr;
    PostExploitLogger*        m_postExploit = nullptr;
    RuleEngine*               m_rules = nullptr;
    DNSFirewall*              m_dns = nullptr;
    BeaconDetector*           m_beacon = nullptr;

    mutable QMutex m_mutex;
    // Caps concurrent heavy analyses (IDA/decompiler/sandbox) process-wide to
    // bound peak memory — see analyzeBufferSync. Released to N in the ctor.
    QSemaphore m_analysisSlots;
    // DEDICATED pool the watcher dispatches file analyses to, so analyses that
    // block on m_analysisSlots can NEVER starve the global QtConcurrent pool (the
    // directory scanner runs there) — which would otherwise stall the whole
    // watcher under load. Sized to the analysis concurrency in the ctor.
    QThreadPool m_analysisPool;
    QHash<QString, InspectedDownload> m_byId;
    QHash<QString, QString>           m_pathToId;
    // sha256 → the verdict it got this session. A re-seen hash must RE-APPLY that
    // verdict (re-quarantine a known-malicious file), NOT be blanket-allowed.
    QHash<QString, DownloadVerdict>   m_verdictCache;
    QHash<QString, qint64>            m_pendingFiles;
    qint64 m_totalInspected = 0;
    qint64 m_totalBlocked = 0;
    qint64 m_totalQuarantined = 0;
    qint64 m_totalAllowed = 0;
    qint64 m_iocsBlocked = 0;
};
