#pragma once
#include <QObject>
#include <QString>
#include <QStringList>
#include <QHash>
#include <QMutex>
#include <QDateTime>
#include <QVariantMap>
#include <QList>

struct SandboxBehavior {
    QStringList syscalls;
    QStringList filesCreated;
    QStringList filesDeleted;
    QStringList filesModified;
    QStringList processesCreated;
    QStringList networkConnections;
    QStringList registryKeysAccessed;
    QStringList persistenceAttempts;
    QStringList memoryProtectionChanges;
    QStringList rawStraceEvents;
    qint64 runtimeMs = 0;
    bool   crashed = false;
    bool   timedOut = false;
};

// How the sandbox exposes "the internet" to the sample.
//   None       — loopback-only namespace (default, safest). strace still captures
//                every connect() target IP:port (the C2 INTENT), nothing leaves.
//   Simulated  — contained fake internet: connect-intent capture PLUS, when an
//                external INetSim/FakeNet sink is configured on the host, the
//                malware's DNS/HTTP/etc. are answered locally so it reveals its
//                C2 domains/URLs/protocol — still nothing reaches the real net.
//   RealGated  — REAL egress, explicit per-run operator opt-in only (dangerous:
//                lets malware phone home / attack others from your IP). Refused
//                unless SENTINEL_ALLOW_REAL_DETONATION=1 is set in the env.
enum class SandboxNetMode { None, Simulated, RealGated };

struct DetonationResult {
    QString id;
    QString filePath;
    QString sha256;
    QString verdict;
    SandboxBehavior behavior;
    QStringList stringsExtracted;
    QStringList policyViolations;   // per-file-type behaviour violations (the FP guard)
    QString   sampleClass;          // executable | image | audio-video | document | archive | script | other
    bool      bubblewrapAvailable = false;
    bool      straceAvailable = false;
    bool      ranInsideSandbox = false;
    QString   isolationTier;   // container | bubblewrap | firejail | strace-only | none | archive
    QDateTime detonatedAt;
    qint64    elapsedMs = 0;
};

class IDAEngine;
class PolymorphicAnalyzer;
class AICodeContextAnalyzer;

class SandboxDetonator : public QObject {
    Q_OBJECT
public:
    explicit SandboxDetonator(QObject* parent = nullptr);
    ~SandboxDetonator();

    void setIDAEngine(IDAEngine* ida);
    void setPolymorphicAnalyzer(PolymorphicAnalyzer* pa);
    void setAICodeContextAnalyzer(AICodeContextAnalyzer* ac);
    void setSandboxRoot(const QString& path);
    void setRuntimeTimeoutSec(int sec);
    // Container image used for the strongest (container) isolation tier. Only
    // used if a container runtime is present AND this image exists locally.
    void setSandboxImage(const QString& image) { m_sandboxImage = image; }
    // Network exposure for detonation. Default None (loopback-only). See
    // SandboxNetMode above. RealGated additionally requires the env opt-in.
    void setNetworkMode(SandboxNetMode m) { m_netMode = m; }
    SandboxNetMode networkMode() const { return m_netMode; }

    void start();
    void stop();
    bool isRunning() const;

    DetonationResult detonate(const QString& filePath);

    // What a given file CLASS is behaviourally allowed to do. Used by the
    // per-format policy: e.g. a media/image file has no legitimate reason to open
    // a socket or spawn a process, while an installer .exe normally does both.
    enum class SampleClass { Executable, Image, AudioVideo, Document, Archive, Script, Other };

    QList<DetonationResult> recentResults(int limit = 50) const;
    QVariantMap stats() const;

signals:
    void logMessage(const QString& level, const QString& msg);
    void detonationComplete(const DetonationResult& r);

private:
    bool   probeBubblewrap();
    bool   probeStrace();
    bool   probeWine();               // can we detonate Windows PEs via Wine?
    bool   probeSimNet();             // can we build the contained simulated-internet?
    // SIMULATED-INTERNET detonation: runs the sample in a PRIVATE network
    // namespace whose only reachable host is a built-in sinkhole (fake DNS + TCP
    // services). The malware "thinks" it has internet — it resolves domains and
    // makes requests — so it reveals its C2 domains/URLs/protocol, but NOTHING
    // reaches the real internet (the namespace has no route out). Experimental;
    // opt-in via SENTINEL_SIM_NET=1; falls back to the no-net path on any failure.
    SandboxBehavior runWithSimNet(const QString& filePath, int timeoutSec);
    void   probeContainerRuntime();   // sets m_containerRuntime + m_containerImageOk
    static bool isWindowsPE(const QString& filePath);   // "MZ" magic
    QString sha256OfFile(const QString& path) const;
    SandboxBehavior runWithContainer(const QString& filePath, int timeoutSec);
    SandboxBehavior runWithBubblewrapStrace(const QString& filePath, int timeoutSec);
    SandboxBehavior runWithFirejailStrace(const QString& filePath, int timeoutSec);
    SandboxBehavior runStraceOnly(const QString& filePath, int timeoutSec);
    QStringList extractStrings(const QString& filePath) const;
    void   parseStraceLine(const QString& line, SandboxBehavior& b);

    // ── Phase 2: archive recursion + per-format behaviour policy ──
    DetonationResult detonateInternal(const QString& filePath, int depth);
    DetonationResult detonateArchive(const QString& filePath, int depth);
    bool   isArchive(const QString& path) const;
    QStringList extractArchive(const QString& path, const QString& destDir,
                               int maxEntries, qint64 maxBytes) const;
    SampleClass classifySample(const QString& path) const;
    static QString sampleClassName(SampleClass c);
    void   evaluateFormatPolicy(DetonationResult& r, int& suspicionScore) const;
    static int severityRank(const QString& verdict);   // for archive worst-of roll-up
    QHash<QString, QString> snapshotDir(const QString& path) const;
    void   diffSnapshots(const QHash<QString, QString>& before,
                          const QHash<QString, QString>& after,
                          SandboxBehavior& b) const;

    bool   m_running = false;
    bool   m_bwrapOk = false;
    bool   m_straceOk = false;
    bool   m_wineOk  = false;   // Wine present → can run Windows PEs
    bool   m_simNetEnabled = false;   // SENTINEL_SIM_NET=1 → use the sinkhole sim-net
    bool   m_simNetOk = false;        // tooling present (ip + bwrap) for sim-net
    QString m_containerRuntime;          // "docker" | "podman" | "" (none)
    bool   m_containerImageOk = false;   // m_sandboxImage exists locally
    QString m_sandboxImage = "sentinel-sandbox:latest";
    QString m_sandboxRoot = "/var/lib/sentinel/sandbox";
    int    m_timeoutSec = 8;
    SandboxNetMode m_netMode = SandboxNetMode::None;
    IDAEngine* m_ida = nullptr;
    PolymorphicAnalyzer* m_poly = nullptr;
    AICodeContextAnalyzer* m_aiCodeCtx = nullptr;
    mutable QMutex m_mutex;
    QList<DetonationResult> m_results;
    qint64 m_total = 0;
    qint64 m_malicious = 0;
};
