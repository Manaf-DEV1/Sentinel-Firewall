// ============================================================================
//  SentinelFirewall v9.6
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================
#pragma once
#include <QObject>
#include <QString>
#include <QStringList>
#include <QHash>
#include <QSet>
#include <QMutex>
#include <QTimer>
#include <QProcess>
#include <QDateTime>
#include <QVariantMap>
#include <QList>

class FirewallEngine;
class AutoIsolation;
class ForensicTimeline;
class PostExploitLogger;
class XDREngine;

enum class ContainerRuntime {
    UNKNOWN, DOCKER, PODMAN, CONTAINERD, KUBERNETES
};

enum class ContainerThreatLevel {
    BENIGN, LOW, MEDIUM, HIGH, CRITICAL
};

enum class ContainerAction {
    NONE, ALERT, QUARANTINE_NETWORK, PAUSE, STOP, KILL
};

struct ImageVulnerability {
    QString cve;
    QString severity;
    QString packageName;
    QString installedVersion;
    QString fixedVersion;
    QString description;
    double  cvssScore = 0.0;
};

struct ImageScanResult {
    QString image;
    QString digest;
    int     totalVulns = 0;
    int     criticalVulns = 0;
    int     highVulns = 0;
    int     mediumVulns = 0;
    int     lowVulns = 0;
    QList<ImageVulnerability> topVulns;
    bool    scanSucceeded = false;
    QString scanError;
    QDateTime scannedAt;
};

struct ContainerInfo {
    QString containerId;
    QString name;
    QString image;
    QString imageDigest;
    QString runtimeUser;
    QString podName;
    QString k8sNamespace;
    QString state;
    QStringList exposedPorts;
    QStringList mountedHostPaths;
    QStringList capabilities;
    bool isPrivileged = false;
    bool hasHostNetwork = false;
    bool hasHostPid = false;
    bool hasHostIpc = false;
    bool mountsDockerSocket = false;
    bool runningAsRoot = false;
    bool usingLatestTag = false;
    bool fromUntrustedRegistry = false;
    int  cveCriticalCount = 0;
    int  cveHighCount = 0;
    QStringList riskFactors;
    ContainerThreatLevel threatLevel = ContainerThreatLevel::BENIGN;
    int  riskScore = 0;
    QDateTime detectedAt;
    QDateTime startedAt;
};

struct ContainerEvent {
    QString id;
    QString rule;
    QString severity;
    QString message;
    QString containerName;
    QString containerId;
    QString podName;
    QString namespace_;
    QString image;
    QString runtimeAction;
    QHash<QString, QString> tags;
    QStringList mitreTechniques;
    bool autoResponseTriggered = false;
    QDateTime timestamp;
};

class ContainerSecurity : public QObject {
    Q_OBJECT
public:
    explicit ContainerSecurity(QObject* parent = nullptr);
    ~ContainerSecurity();

    void setFirewallEngine(FirewallEngine* fw);
    void setAutoIsolation(AutoIsolation* a);
    void setForensicTimeline(ForensicTimeline* t);
    void setPostExploitLogger(PostExploitLogger* p);
    void setXDREngine(XDREngine* x);

    void setFalcoLogPath(const QString& path);
    void setPollIntervalSec(int sec);
    void setTrivyScanIntervalSec(int sec);
    void setAutoQuarantineEnabled(bool on);
    void addTrustedRegistry(const QString& registry);
    void setMaxAllowedCriticalCVEs(int n);

    void start();
    void stop();
    bool isRunning() const;

    bool isFalcoAvailable() const;
    bool isDockerAvailable() const;
    bool isPodmanAvailable() const;
    bool isTrivyAvailable() const;
    bool isContainerdAvailable() const;
    ContainerRuntime detectedRuntime() const;

    QStringList runningContainers() const;
    QList<ContainerInfo> containerInventory() const;
    QStringList vulnerableImages() const;
    ImageScanResult imageVulnerabilities(const QString& image) const;
    QList<ContainerEvent> recentEvents(int limit = 200) const;
    QList<ContainerInfo> highRiskContainers() const;

    bool scanImageNow(const QString& image);
    bool quarantineContainer(const QString& containerId, ContainerAction action,
                              const QString& reason);
    bool releaseQuarantine(const QString& containerId);

    QVariantMap stats() const;

signals:
    void logMessage(const QString& level, const QString& msg);
    void newEvent(const ContainerEvent& e);
    void criticalThreat(const ContainerEvent& e);
    void containerDiscovered(const ContainerInfo& c);
    void containerHighRisk(const ContainerInfo& c);
    void imageScanned(const ImageScanResult& r);
    void containerQuarantined(const QString& containerId, const QString& action,
                               const QString& reason);
    void driftDetected(const QString& containerId, const QString& diff);

private slots:
    void onPollTimer();
    void onTrivyTimer();
    void onDockerEventOutput();

private:
    bool   probeFalco();
    bool   probeDocker();
    bool   probePodman();
    bool   probeContainerd();
    bool   probeTrivy();
    void   parseFalcoLog();
    void   scanRunningContainers();
    void   detectContainerDrift();
    void   processFalcoEvent(ContainerEvent& e);
    void   computeContainerRisk(ContainerInfo& c);
    QString runtimeBinary() const;
    void   startDockerEventStream();
    void   runTrivyScans();
    ContainerThreatLevel parseSeverity(const QString& s) const;
    QString threatLevelString(ContainerThreatLevel t) const;
    void   recordToTimeline(const ContainerEvent& e);
    void   reportToPostExploit(const ContainerEvent& e);
    void   forwardToXDR(const ContainerEvent& e);
    void   considerAutoResponse(const ContainerEvent& e);
    QString resolveContainerToHost(const QString& containerId) const;

    bool m_running = false;
    bool m_falcoOk = false;
    bool m_dockerOk = false;
    bool m_podmanOk = false;
    bool m_containerdOk = false;
    bool m_trivyOk = false;
    ContainerRuntime m_runtime = ContainerRuntime::UNKNOWN;

    QString m_falcoLog = "/var/log/falco.log";
    qint64  m_lastFalcoOffset = 0;
    int     m_pollSec = 30;
    int     m_trivyScanSec = 3600;
    bool    m_autoQuarantine = true;
    int     m_maxAllowedCriticalCVEs = 0;
    QSet<QString> m_trustedRegistries;

    QTimer*   m_pollTimer = nullptr;
    QTimer*   m_trivyTimer = nullptr;
    QProcess* m_dockerEventsProc = nullptr;

    FirewallEngine*    m_fw = nullptr;
    AutoIsolation*     m_isolation = nullptr;
    ForensicTimeline*  m_timeline = nullptr;
    PostExploitLogger* m_postExploit = nullptr;
    XDREngine*         m_xdr = nullptr;

    mutable QMutex m_mutex;
    QList<ContainerEvent>            m_events;
    QHash<QString, ContainerInfo>    m_inventory;
    QHash<QString, ImageScanResult>  m_scanResults;
    QHash<QString, QString>          m_quarantined;
    QStringList                      m_vulnerableImagesCache;
    QHash<QString, QString>          m_lastSeenDigests;

    qint64 m_eventsTotal = 0;
    qint64 m_criticalEventsTotal = 0;
    qint64 m_containersInventoried = 0;
    qint64 m_imagesScanned = 0;
    qint64 m_autoQuarantinesApplied = 0;
    qint64 m_driftDetections = 0;
};
