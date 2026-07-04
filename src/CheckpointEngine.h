#pragma once
#include <QObject>
#include <QString>
#include <QStringList>
#include <QHash>
#include <QMutex>
#include <QTimer>
#include <QDateTime>
#include <QVariantMap>
#include <QList>

enum class CheckpointType { FIREWALL_SELF, LINUX_HOST, WINDOWS_HOST, OT_DEVICE };
enum class CheckpointMethod { TIMESHIFT, BTRFS_SNAPSHOT, LVM_SNAPSHOT, FILE_BACKUP, WINDOWS_VSS, MANUAL };

struct Checkpoint {
    QString id;
    QString hostId;
    QString hostName;
    CheckpointType type;
    CheckpointMethod method;
    QString storagePath;
    QStringList trackedDirs;
    QHash<QString, QString> packageInventory;
    QHash<QString, QString> serviceInventory;
    QHash<QString, QString> fileHashInventory;
    QStringList registrySnapshots;
    QString reason;
    bool   verified = false;
    qint64 sizeBytes = 0;
    QDateTime createdAt;
    QDateTime restoredAt;
    bool   wasRestored = false;
};

class FirewallEngine;
class DeviceController;
class WindowsDeviceAgent;
class ForensicTimeline;

class CheckpointEngine : public QObject {
    Q_OBJECT
public:
    explicit CheckpointEngine(QObject* parent = nullptr);
    ~CheckpointEngine();

    void setStorageRoot(const QString& path);
    void setMaxCheckpointsPerHost(int n);
    void setAutoCheckpointOnDeviceBoot(bool enabled);
    void setDeviceController(DeviceController* dc);
    void setWindowsAgent(WindowsDeviceAgent* wa);
    void setForensicTimeline(ForensicTimeline* t);

    void start();
    void stop();
    bool isRunning() const;

    QString createFirewallCheckpoint(const QString& reason);
    QString createLinuxHostCheckpoint(const QString& hostIp, const QString& sshUser, const QString& reason);
    QString createWindowsHostCheckpoint(const QString& hostIp, const QString& reason);

    bool restoreCheckpoint(const QString& checkpointId);
    bool deleteCheckpoint(const QString& checkpointId);

    QList<Checkpoint> checkpointsFor(const QString& hostId) const;
    QList<Checkpoint> allCheckpoints() const;
    Checkpoint        latestCheckpoint(const QString& hostId) const;

    bool   isTimeshiftAvailable() const;
    bool   isBtrfsAvailable() const;
    bool   isLVMAvailable() const;

    QVariantMap stats() const;

signals:
    void logMessage(const QString& level, const QString& msg);
    void checkpointCreated(const Checkpoint& c);
    void checkpointRestored(const Checkpoint& c);
    void checkpointFailed(const QString& reason);

private:
    bool   probeTimeshift();
    bool   probeBtrfs();
    bool   probeLVM();

    Checkpoint doFirewallSelfBackup(const QString& reason);
    Checkpoint doLinuxHostBackup(const QString& hostIp, const QString& sshUser, const QString& reason);
    Checkpoint doWindowsHostBackup(const QString& hostIp, const QString& reason);

    bool       restoreFirewallSelf(const Checkpoint& c);
    bool       restoreLinuxHost(const Checkpoint& c);
    bool       restoreWindowsHost(const Checkpoint& c);

    QString    runShell(const QString& cmd, int timeoutMs = 30000) const;
    QHash<QString, QString> snapshotPackages() const;
    QHash<QString, QString> snapshotServices() const;
    QHash<QString, QString> snapshotFiles(const QStringList& dirs) const;
    void       saveCheckpointMetadata(const Checkpoint& c);
    void       loadAllMetadata();

    bool m_running = false;
    bool m_timeshiftOk = false;
    bool m_btrfsOk = false;
    bool m_lvmOk = false;
    int  m_maxPerHost = 5;
    bool m_autoOnBoot = true;
    QString m_storageRoot = "/var/lib/sentinel/checkpoints";

    DeviceController*  m_devCtrl = nullptr;
    WindowsDeviceAgent* m_winAgent = nullptr;
    ForensicTimeline*   m_timeline = nullptr;

    mutable QMutex m_mutex;
    QHash<QString, Checkpoint> m_checkpoints;
};
