// ============================================================================
//  SentinelFirewall v9.9
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================
#pragma once
#include <QObject>
#include <QHash>
#include <QSet>
#include <QMutex>
#include <QTimer>
#include <QDateTime>
#include <QStringList>
#include <QVariantMap>
#include <QList>

class FirewallEngine;
class ForensicTimeline;
class PostExploitLogger;
class XDREngine;
class AutoIsolation;

enum class DeviceAction {
    QUARANTINE,
    ISOLATE,
    RESTORE,
    INVESTIGATE,
    RESTART,
    SHUTDOWN,
    WAKE,
    THROTTLE,
    KILL_PROCESS,
    BLOCK_MAC
};

enum class DeviceState {
    NORMAL,
    QUARANTINED,
    ISOLATED,
    INVESTIGATING,
    OFFLINE,
    THROTTLED,
    VLAN_QUARANTINE
};

enum class ControlMode {
    BLOCK_ALL,
    BLOCK_INTERNET_ONLY,
    BLOCK_LAN_ONLY,
    BANDWIDTH_LIMIT,
    REDIRECT_TO_HONEYPOT,
    VLAN_MOVE
};

enum class ControlReason {
    MALWARE_DETECTED,
    C2_BEACON,
    UNAUTHORIZED_ACCESS,
    POLICY_VIOLATION,
    INCIDENT_RESPONSE,
    DATA_EXFILTRATION,
    ADMIN_MANUAL,
    AUTOMATED_DETECTION,
    INVESTIGATION,
    OTHER
};

struct DeviceControlRecord {
    QString    ip;
    QString    mac;
    QString    hostname;
    DeviceState state = DeviceState::NORMAL;
    DeviceState previousState = DeviceState::NORMAL;
    ControlMode mode = ControlMode::BLOCK_ALL;
    ControlReason reasonCode = ControlReason::OTHER;
    QString    appliedBy;
    QString    reason;
    QStringList nftHandles;
    QStringList tcHandles;
    int        bandwidthKbps = 0;
    QString    quarantineVlan;
    QDateTime  appliedAt;
    QDateTime  expiresAt;
    QStringList history;
    bool       persistent = true;
};

class DeviceController : public QObject {
    Q_OBJECT
public:
    explicit DeviceController(QObject* parent = nullptr);
    ~DeviceController();

    void setFirewallEngine(FirewallEngine* fw);
    void setForensicTimeline(ForensicTimeline* t);
    void setPostExploitLogger(PostExploitLogger* p);
    void setXDREngine(XDREngine* x);

    void setStatePath(const QString& path);
    void setExpiryCheckIntervalSec(int s);
    void setSSHKeyPath(const QString& path);
    void setLanCIDR(const QString& cidr);
    void setQuarantineVLAN(const QString& vlan);
    void setHoneypotRedirectIP(const QString& ip);
    void setManagedSwitchTarget(const QString& host, const QString& community);

    void start();
    void stop();
    bool isRunning() const;

    bool quarantine(const QString& ip, const QString& reason, int durationMin = 60,
                     ControlMode mode = ControlMode::BLOCK_ALL,
                     ControlReason reasonCode = ControlReason::OTHER);
    bool isolate(const QString& ip, const QString& reason,
                  ControlReason reasonCode = ControlReason::OTHER);
    bool throttle(const QString& ip, int kbps, const QString& reason);
    bool restore(const QString& ip);
    int  restoreAll(const QString& reason);
    bool investigate(const QString& ip);

    bool quarantineByMAC(const QString& mac, const QString& reason, int durationMin = 60);
    int  quarantineSubnet(const QString& cidr, const QString& reason);

    bool wake(const QString& mac);
    bool wake(const QString& mac, const QString& broadcastIP);
    bool restartRemote(const QString& ip);
    bool shutdownRemote(const QString& ip);
    bool killProcessOnDevice(const QString& ip, int pid);

    bool disableSwitchPort(const QString& macOrIp);

    DeviceState stateOf(const QString& ip) const;
    DeviceControlRecord record(const QString& ip) const;
    QList<DeviceControlRecord> allRecords() const;
    QList<DeviceControlRecord> activeQuarantines() const;
    QVariantMap stats() const;

signals:
    void logMessage(const QString& level, const QString& msg);
    void deviceStateChanged(const QString& ip, DeviceState newState);
    void quarantineApplied(const DeviceControlRecord& r);
    void quarantineExpired(const QString& ip);
    void deviceRestored(const QString& ip);

private slots:
    void onExpiryTimer();

private:
    bool   ensureNftTable();
    bool   nftAddBlock(const QString& ip, ControlMode mode, QStringList& handlesOut);
    bool   nftAddMacBlock(const QString& mac, QStringList& handlesOut);
    bool   nftRemoveHandles(const QStringList& handles);
    bool   tcThrottleAdd(const QString& ip, int kbps, QStringList& handlesOut);
    bool   tcRemoveThrottle(const QStringList& handles);
    bool   moveToVlan(const QString& macOrIp, const QString& vlan);
    QString resolveInterfaceForIp(const QString& ip);
    bool   sshExec(const QString& ip, const QString& cmd, QString& output, int timeoutMs = 5000);
    bool   savePersistentState();
    bool   loadPersistentState();
    // *ok (when provided) is set true ONLY if the process started, finished within
    // the timeout, AND exited 0. A missing binary / crash / timeout is a hard
    // failure — callers must not treat empty output as success (was a fail-open).
    QString runCmd(const QString& cmd, const QStringList& args, int timeoutMs = 5000, bool* ok = nullptr);
    QString stateToString(DeviceState s) const;
    QString reasonCodeToString(ControlReason r) const;
    QString modeToString(ControlMode m) const;
    void   forwardToXDR(const DeviceControlRecord& r, const QString& action);
    void   recordToTimeline(const DeviceControlRecord& r, const QString& action);

    bool   m_running = false;
    bool   m_nftTableReady = false;
    QString m_statePath = "/var/lib/sentinel/device_controller_state.json";
    QString m_sshKeyPath = "/etc/sentinel/id_sentinel";
    QString m_lanCIDR = "192.168.0.0/16";
    QString m_quarantineVlan;
    QString m_honeypotRedirectIP;
    QString m_switchHost;
    QString m_switchCommunity;
    int    m_expiryCheckSec = 60;
    QTimer* m_expiryTimer = nullptr;

    FirewallEngine*    m_fw = nullptr;
    ForensicTimeline*  m_timeline = nullptr;
    PostExploitLogger* m_postExploit = nullptr;
    XDREngine*         m_xdr = nullptr;

    mutable QMutex m_mutex;
    QHash<QString, DeviceControlRecord> m_records;
    qint64 m_quarantineCount = 0;
    qint64 m_isolatedCount   = 0;
    qint64 m_throttleCount   = 0;
    qint64 m_restoreCount    = 0;
    qint64 m_expiriesProcessed = 0;
    qint64 m_remoteActions   = 0;
};
