#pragma once
#include <QObject>
#include <QString>
#include <QStringList>
#include <QHash>
#include <QSet>
#include <QMutex>
#include <QTimer>
#include <QDateTime>
#include <QVariantMap>
#include <QList>

class FirewallEngine;
class DeviceController;
class CheckpointEngine;
class ForensicTimeline;

enum class IsolationMode { LAN_ONLY, FULL_ISOLATION, QUARANTINE_VLAN, BLOCK_ALL };
enum class IsolationReason { POLYMORPHIC_MALWARE, AI_USING_MALWARE, RANSOMWARE_BEHAVIOR, C2_BEACON,
                              OT_DANGEROUS_COMMAND, INSIDER_THREAT, PENTEST_TOOL_DETECTED,
                              MEMORY_ROOTKIT, CONTAINER_ESCAPE, MANUAL_ADMIN, OTHER };

struct IsolationRecord {
    QString id;
    QString deviceIp;
    QString deviceMac;
    QString deviceHostname;
    IsolationMode mode = IsolationMode::LAN_ONLY;
    IsolationReason reason = IsolationReason::OTHER;
    QString sourceEngine;
    QString severityWhenIsolated;
    QString triggerDescription;
    QString nftRule;
    bool   active = false;
    bool   restoreCheckpointTriggered = false;
    QString triggeredCheckpointId;
    QString triggeredRestoreId;
    QDateTime isolatedAt;
    QDateTime releasedAt;
    QString releasedBy;
};

class AutoIsolation : public QObject {
    Q_OBJECT
public:
    explicit AutoIsolation(QObject* parent = nullptr);
    ~AutoIsolation();

    void setFirewallEngine(FirewallEngine* fw);
    void setDeviceController(DeviceController* dc);
    void setCheckpointEngine(CheckpointEngine* ck);
    void setForensicTimeline(ForensicTimeline* t);
    void setHomeNetwork(const QString& cidr);
    void setAutoRestoreEnabled(bool enabled);
    void setAutoRestoreThreshold(double maliciousScoreThreshold);

    void start();
    void stop();
    bool isRunning() const;

    QString isolateDevice(const QString& deviceIp, IsolationMode mode,
                           IsolationReason reason, const QString& sourceEngine,
                           const QString& severity, const QString& description);
    bool   releaseDevice(const QString& deviceIp, const QString& releasedBy);
    bool   triggerCheckpointRestore(const QString& deviceIp);

    bool   isIsolated(const QString& deviceIp) const;
    QList<IsolationRecord> activeIsolations() const;
    QList<IsolationRecord> allIsolations(int limit = 200) const;

    QVariantMap stats() const;

public slots:
    void onThreatDetected(const QString& deviceIp, const QString& sourceEngine,
                          const QString& severity, const QString& description,
                          IsolationReason reason);

signals:
    void logMessage(const QString& level, const QString& msg);
    void deviceIsolated(const IsolationRecord& r);
    void deviceReleased(const IsolationRecord& r);
    void restoreTriggered(const QString& deviceIp, const QString& checkpointId);

private:
    QString applyNftIsolation(const QString& deviceIp, IsolationMode mode);
    bool   removeNftIsolation(const QString& deviceIp);
    QString runShell(const QString& cmd, int timeoutMs = 10000) const;

    bool m_running = false;
    bool m_autoRestoreEnabled = false;
    double m_autoRestoreThreshold = 0.85;
    QString m_homeNetwork = "192.168.0.0/16";
    FirewallEngine*    m_fw = nullptr;
    DeviceController*  m_devCtrl = nullptr;
    CheckpointEngine*  m_checkpoint = nullptr;
    ForensicTimeline*  m_timeline = nullptr;
    mutable QMutex m_mutex;
    QHash<QString, IsolationRecord> m_active;
    QList<IsolationRecord> m_history;
    qint64 m_totalIsolations = 0;
    qint64 m_totalRestores = 0;
};
