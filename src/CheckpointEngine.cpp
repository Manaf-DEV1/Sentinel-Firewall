#include "CheckpointEngine.h"
#include "ForensicTimeline.h"
#include <QFile>
#include <QFileInfo>
#include <QDir>
#include <QDirIterator>
#include <QProcess>
#include <QMutexLocker>
#include <QUuid>
#include <QCryptographicHash>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QRegularExpression>
#include <QSet>
#include <QJsonValue>
#include <QHostAddress>

namespace {
// These values flow into shell commands run via `bash -c` (which CheckpointEngine
// needs for pipes/redirects/remote ssh), so each must be made injection-proof.

// A checkpoint host id must be a real IPv4/IPv6 literal — it ends up in scp/ssh
// targets and in the storage path. Reject anything that could carry metacharacters.
bool ck_validHostIp(const QString& ip) { return !ip.isEmpty() && !QHostAddress(ip).isNull(); }

// SSH username: a conservative POSIX account name.
bool ck_validSshUser(const QString& u) {
    static const QRegularExpression re(QStringLiteral("^[a-z_][a-z0-9_-]{0,31}$"));
    return re.match(u).hasMatch();
}

// `reason` is free text that ends up inside a quoted shell argument. We can't
// restrict its vocabulary, so strip every shell-significant character, leaving a
// readable comment that cannot break out of its quoting.
QString ck_safeComment(const QString& s) {
    QString r;
    for (const QChar& c : s) {
        if (c.isLetterOrNumber() || c == ' ' || c == '.' || c == ',' ||
            c == ':' || c == '_' || c == '-' || c == '/' )
            r += c;
        else r += ' ';
    }
    return r.simplified().left(120);
}
} // namespace

CheckpointEngine::CheckpointEngine(QObject* parent) : QObject(parent) {}
CheckpointEngine::~CheckpointEngine() { stop(); }

void CheckpointEngine::setStorageRoot(const QString& p) { m_storageRoot = p; }
void CheckpointEngine::setMaxCheckpointsPerHost(int n) { m_maxPerHost = n; }
void CheckpointEngine::setAutoCheckpointOnDeviceBoot(bool b) { m_autoOnBoot = b; }
void CheckpointEngine::setDeviceController(DeviceController* dc) { m_devCtrl = dc; }
void CheckpointEngine::setWindowsAgent(WindowsDeviceAgent* wa) { m_winAgent = wa; }
void CheckpointEngine::setForensicTimeline(ForensicTimeline* t) { m_timeline = t; }

bool CheckpointEngine::probeTimeshift()
{
    QProcess p; p.start("timeshift", {"--version"});
    if (!p.waitForFinished(2000)) { p.kill(); p.waitForFinished(500); }
    return p.exitCode() == 0;
}

bool CheckpointEngine::probeBtrfs()
{
    QProcess p; p.start("btrfs", {"--version"});
    if (!p.waitForFinished(2000)) { p.kill(); p.waitForFinished(500); }
    if (p.exitCode() != 0) return false;
    QProcess m; m.start("btrfs", {"filesystem", "show", "/"});
    if (!m.waitForFinished(2000)) { m.kill(); m.waitForFinished(500); }
    return m.exitCode() == 0;
}

bool CheckpointEngine::probeLVM()
{
    QProcess p; p.start("lvs", {"--noheadings"});
    if (!p.waitForFinished(2000)) { p.kill(); p.waitForFinished(500); }
    return p.exitCode() == 0;
}

void CheckpointEngine::start()
{
    if (m_running) return;
    m_running = true;
    m_timeshiftOk = probeTimeshift();
    m_btrfsOk = probeBtrfs();
    m_lvmOk = probeLVM();
    QDir().mkpath(m_storageRoot);
    loadAllMetadata();
    emit logMessage("INFO",
        QString("[Checkpoint] Started timeshift=%1 btrfs=%2 lvm=%3 root=%4 max_per_host=%5 auto_on_boot=%6")
            .arg(m_timeshiftOk ? "yes" : "no")
            .arg(m_btrfsOk ? "yes" : "no")
            .arg(m_lvmOk ? "yes" : "no")
            .arg(m_storageRoot).arg(m_maxPerHost).arg(m_autoOnBoot ? "yes" : "no"));
}

void CheckpointEngine::stop() { m_running = false; }
bool CheckpointEngine::isRunning() const { return m_running; }
bool CheckpointEngine::isTimeshiftAvailable() const { return m_timeshiftOk; }
bool CheckpointEngine::isBtrfsAvailable() const { return m_btrfsOk; }
bool CheckpointEngine::isLVMAvailable() const { return m_lvmOk; }

QString CheckpointEngine::runShell(const QString& cmd, int timeoutMs) const
{
    QProcess p;
    p.setProcessChannelMode(QProcess::MergedChannels);
    p.start("bash", {"-c", cmd});
    if (!p.waitForFinished(timeoutMs)) {
        p.kill();
        p.waitForFinished(500);
    }
    return QString::fromUtf8(p.readAll());
}

QHash<QString, QString> CheckpointEngine::snapshotPackages() const
{
    QHash<QString, QString> pkgs;
    QString out = runShell("dpkg-query -W -f='${Package}|${Version}\\n' 2>/dev/null", 15000);
    for (const QString& line : out.split('\n', Qt::SkipEmptyParts)) {
        QStringList parts = line.split('|');
        if (parts.size() == 2) pkgs[parts[0].trimmed()] = parts[1].trimmed();
    }
    if (pkgs.isEmpty()) {
        QString out2 = runShell("rpm -qa --qf '%{NAME}|%{VERSION}-%{RELEASE}\\n' 2>/dev/null", 15000);
        for (const QString& line : out2.split('\n', Qt::SkipEmptyParts)) {
            QStringList parts = line.split('|');
            if (parts.size() == 2) pkgs[parts[0].trimmed()] = parts[1].trimmed();
        }
    }
    return pkgs;
}

QHash<QString, QString> CheckpointEngine::snapshotServices() const
{
    QHash<QString, QString> svcs;
    QString out = runShell("systemctl list-unit-files --type=service --no-legend --no-pager 2>/dev/null", 10000);
    for (const QString& line : out.split('\n', Qt::SkipEmptyParts)) {
        QStringList parts = line.split(QRegularExpression("\\s+"), Qt::SkipEmptyParts);
        if (parts.size() >= 2) svcs[parts[0].trimmed()] = parts[1].trimmed();
    }
    return svcs;
}

QHash<QString, QString> CheckpointEngine::snapshotFiles(const QStringList& dirs) const
{
    QHash<QString, QString> hashes;
    for (const QString& d : dirs) {
        QDirIterator it(d, QDir::Files, QDirIterator::Subdirectories);
        int count = 0;
        while (it.hasNext() && count < 5000) {
            QString path = it.next();
            QFile f(path);
            if (!f.open(QFile::ReadOnly)) continue;
            QCryptographicHash h(QCryptographicHash::Sha256);
            h.addData(&f);
            hashes[path] = h.result().toHex();
            f.close();
            count++;
        }
    }
    return hashes;
}

Checkpoint CheckpointEngine::doFirewallSelfBackup(const QString& reason)
{
    Checkpoint c;
    c.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
    c.hostId = "firewall-self";
    c.hostName = "sentinel-firewall";
    c.type = CheckpointType::FIREWALL_SELF;
    c.reason = reason;
    c.createdAt = QDateTime::currentDateTimeUtc();
    c.trackedDirs = {"/etc/sentinel", "/var/lib/sentinel", "/usr/local/bin",
                     "/etc/nftables.conf", "/etc/sysctl.d", "/etc/systemd/system"};

    QString cpDir = m_storageRoot + "/firewall-self/" + c.id;
    QDir().mkpath(cpDir);
    c.storagePath = cpDir;

    if (m_timeshiftOk) {
        QString tsName = "sentinel-" + c.id;
        QString out = runShell(
            QString("timeshift --create --comments 'sentinel: %1' --tags S 2>&1 | tail -10").arg(reason),
            120000);
        if (out.contains("Created") || out.contains("complete", Qt::CaseInsensitive)) {
            c.method = CheckpointMethod::TIMESHIFT;
            emit logMessage("INFO", "[Checkpoint] Timeshift snapshot created: " + tsName);
        } else {
            c.method = CheckpointMethod::FILE_BACKUP;
            emit logMessage("WARN", "[Checkpoint] Timeshift failed, falling back to file backup");
        }
    }
    if (c.method != CheckpointMethod::TIMESHIFT) {
        if (m_btrfsOk) {
            QString out = runShell(QString("btrfs subvolume snapshot -r / %1/btrfs-snap 2>&1").arg(cpDir), 60000);
            if (!out.contains("ERROR")) {
                c.method = CheckpointMethod::BTRFS_SNAPSHOT;
                emit logMessage("INFO", "[Checkpoint] Btrfs snapshot created");
            }
        }
        if (c.method != CheckpointMethod::BTRFS_SNAPSHOT) {
            c.method = CheckpointMethod::FILE_BACKUP;
            for (const QString& d : c.trackedDirs) {
                if (!QFile::exists(d)) continue;
                QString destBase = cpDir + "/files" + d;
                QDir().mkpath(QFileInfo(destBase).absolutePath());
                runShell(QString("cp -a --parents %1 %2/files/ 2>&1").arg(d, cpDir), 60000);
            }
        }
    }

    c.packageInventory = snapshotPackages();
    c.serviceInventory = snapshotServices();
    c.fileHashInventory = snapshotFiles({"/etc/sentinel", "/usr/local/bin"});

    QFileInfo fi(cpDir);
    c.sizeBytes = QDir(cpDir).count() * 1024;
    QString duOut = runShell(QString("du -sb %1 2>/dev/null | cut -f1").arg(cpDir));
    bool ok = false;
    qint64 sz = duOut.trimmed().toLongLong(&ok);
    if (ok) c.sizeBytes = sz;
    c.verified = true;
    return c;
}

QString CheckpointEngine::createFirewallCheckpoint(const QString& reason)
{
    Checkpoint c = doFirewallSelfBackup(reason);
    {
        QMutexLocker lk(&m_mutex);
        m_checkpoints[c.id] = c;
        QList<Checkpoint> hist;
        for (const Checkpoint& cc : m_checkpoints) if (cc.hostId == c.hostId) hist.append(cc);
        std::sort(hist.begin(), hist.end(), [](const Checkpoint& a, const Checkpoint& b){
            return a.createdAt < b.createdAt;
        });
        while (hist.size() > m_maxPerHost) {
            Checkpoint old = hist.takeFirst();
            QDir(old.storagePath).removeRecursively();
            m_checkpoints.remove(old.id);
        }
    }
    saveCheckpointMetadata(c);
    emit checkpointCreated(c);
    if (m_timeline) {
        m_timeline->recordEvent("CheckpointEngine", "checkpoint_created", "INFO",
            "system", c.hostId,
            QString("Checkpoint %1 (%2) - %3 packages, %4 services, %5 files tracked")
                .arg(c.id, reason).arg(c.packageInventory.size())
                .arg(c.serviceInventory.size()).arg(c.fileHashInventory.size()));
    }
    emit logMessage("INFO",
        QString("[Checkpoint] %1 created for firewall - method=%2 packages=%3 services=%4 size=%5MB")
            .arg(c.id).arg(int(c.method))
            .arg(c.packageInventory.size()).arg(c.serviceInventory.size())
            .arg(c.sizeBytes / (1024 * 1024)));
    return c.id;
}

Checkpoint CheckpointEngine::doLinuxHostBackup(const QString& hostIp, const QString& sshUser, const QString& reason)
{
    Checkpoint c;
    c.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
    c.hostId = "linux-" + hostIp;
    c.hostName = hostIp;
    c.type = CheckpointType::LINUX_HOST;
    c.reason = reason;
    c.createdAt = QDateTime::currentDateTimeUtc();
    QString cpDir = m_storageRoot + "/" + c.hostId + "/" + c.id;
    QDir().mkpath(cpDir);
    c.storagePath = cpDir;
    if (!ck_validHostIp(hostIp) || !ck_validSshUser(sshUser)) { c.verified = false; return c; }
    const QString safeReason = ck_safeComment(reason);
    QString sshTarget = sshUser + "@" + hostIp;
    QString tsCheck = runShell(
        QString("ssh -o ConnectTimeout=5 -o StrictHostKeyChecking=no %1 'which timeshift' 2>/dev/null").arg(sshTarget), 10000);
    if (!tsCheck.trimmed().isEmpty()) {
        QString out = runShell(
            QString("ssh %1 'sudo timeshift --create --comments \"sentinel: %2\" --tags S' 2>&1 | tail -3")
                .arg(sshTarget, safeReason), 180000);
        if (out.contains("complete", Qt::CaseInsensitive)) {
            c.method = CheckpointMethod::TIMESHIFT;
            emit logMessage("INFO", "[Checkpoint] Remote timeshift on " + hostIp);
        }
    }
    if (c.method != CheckpointMethod::TIMESHIFT) {
        c.method = CheckpointMethod::FILE_BACKUP;
        runShell(QString("ssh %1 'dpkg-query -W -f=\"${Package}|${Version}\\n\"' > %2/packages.txt 2>/dev/null")
                 .arg(sshTarget, cpDir), 60000);
        runShell(QString("ssh %1 'sudo tar -czf - /etc 2>/dev/null' > %2/etc.tar.gz 2>/dev/null")
                 .arg(sshTarget, cpDir), 120000);
    }
    c.verified = QFile::exists(cpDir);
    return c;
}

QString CheckpointEngine::createLinuxHostCheckpoint(const QString& hostIp, const QString& sshUser, const QString& reason)
{
    if (!ck_validHostIp(hostIp) || !ck_validSshUser(sshUser)) {
        emit logMessage("WARN", QString("[Checkpoint] refused Linux checkpoint — invalid host '%1' or user '%2'")
                                    .arg(hostIp.left(48), sshUser.left(32)));
        emit checkpointFailed("invalid host/user");
        return QString();
    }
    Checkpoint c = doLinuxHostBackup(hostIp, sshUser, reason);
    {
        QMutexLocker lk(&m_mutex);
        m_checkpoints[c.id] = c;
    }
    saveCheckpointMetadata(c);
    emit checkpointCreated(c);
    return c.id;
}

Checkpoint CheckpointEngine::doWindowsHostBackup(const QString& hostIp, const QString& reason)
{
    Checkpoint c;
    c.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
    c.hostId = "windows-" + hostIp;
    c.hostName = hostIp;
    c.type = CheckpointType::WINDOWS_HOST;
    c.method = CheckpointMethod::WINDOWS_VSS;
    c.reason = reason;
    c.createdAt = QDateTime::currentDateTimeUtc();
    QString cpDir = m_storageRoot + "/" + c.hostId + "/" + c.id;
    QDir().mkpath(cpDir);
    c.storagePath = cpDir;
    if (!ck_validHostIp(hostIp)) { c.verified = false; return c; }
    QString psCmd = QString("Checkpoint-Computer -Description 'Sentinel: %1' -RestorePointType MODIFY_SETTINGS").arg(ck_safeComment(reason));
    QString out = runShell(
        QString("psexec \\\\%1 -s -nobanner powershell.exe -Command \"%2\" 2>&1 | tail -5")
            .arg(hostIp, psCmd), 60000);
    if (!out.contains("error", Qt::CaseInsensitive) && !out.contains("denied", Qt::CaseInsensitive)) {
        c.verified = true;
    } else {
        c.verified = false;
        c.reason += " (Windows VSS attempt may have failed - verify on host)";
    }
    return c;
}

QString CheckpointEngine::createWindowsHostCheckpoint(const QString& hostIp, const QString& reason)
{
    if (!ck_validHostIp(hostIp)) {
        emit logMessage("WARN", QString("[Checkpoint] refused Windows checkpoint — invalid host '%1'")
                                    .arg(hostIp.left(48)));
        emit checkpointFailed("invalid host");
        return QString();
    }
    Checkpoint c = doWindowsHostBackup(hostIp, reason);
    {
        QMutexLocker lk(&m_mutex);
        m_checkpoints[c.id] = c;
    }
    saveCheckpointMetadata(c);
    emit checkpointCreated(c);
    return c.id;
}

bool CheckpointEngine::restoreFirewallSelf(const Checkpoint& c)
{
    emit logMessage("WARN", QString("[Checkpoint] RESTORE STARTING for %1 - method=%2").arg(c.id).arg(int(c.method)));

    if (c.method == CheckpointMethod::TIMESHIFT) {
        QString out = runShell("timeshift --restore --skip-grub --yes 2>&1 | tail -10", 600000);
        if (out.contains("complete", Qt::CaseInsensitive)) {
            emit logMessage("INFO", "[Checkpoint] Timeshift restore complete (reboot recommended)");
            return true;
        }
        emit logMessage("WARN", "[Checkpoint] Timeshift restore failed: " + out.left(300));
        return false;
    }

    if (c.method == CheckpointMethod::BTRFS_SNAPSHOT) {
        emit logMessage("WARN", "[Checkpoint] Btrfs restore requires manual intervention - root cannot self-restore. See INSTALL_GUIDE.");
        return false;
    }

    if (c.method == CheckpointMethod::FILE_BACKUP) {
        QString filesDir = c.storagePath + "/files";
        if (!QFile::exists(filesDir)) return false;

        QHash<QString, QString> currentPkgs = snapshotPackages();
        QStringList toRemove, toReinstall;
        for (auto it = currentPkgs.constBegin(); it != currentPkgs.constEnd(); ++it) {
            if (!c.packageInventory.contains(it.key())) toRemove.append(it.key());
        }
        for (auto it = c.packageInventory.constBegin(); it != c.packageInventory.constEnd(); ++it) {
            if (!currentPkgs.contains(it.key())) toReinstall.append(it.key());
        }
        if (!toRemove.isEmpty()) {
            emit logMessage("INFO", QString("[Checkpoint] Removing %1 packages installed since checkpoint").arg(toRemove.size()));
            QString cmd = "DEBIAN_FRONTEND=noninteractive apt-get remove -y " + toRemove.join(" ");
            runShell(cmd, 300000);
        }
        if (!toReinstall.isEmpty()) {
            emit logMessage("INFO", QString("[Checkpoint] Reinstalling %1 packages that were removed since checkpoint").arg(toReinstall.size()));
            QString cmd = "DEBIAN_FRONTEND=noninteractive apt-get install -y " + toReinstall.join(" ");
            runShell(cmd, 600000);
        }

        for (const QString& d : c.trackedDirs) {
            QString src = filesDir + d;
            if (QFile::exists(src)) {
                runShell(QString("cp -a %1 %2 2>&1").arg(src, QFileInfo(d).absolutePath()), 60000);
            }
        }
        emit logMessage("INFO", "[Checkpoint] File-backup restore complete");
        return true;
    }
    return false;
}

bool CheckpointEngine::restoreLinuxHost(const Checkpoint& c)
{
    QString hostIp = c.hostName;
    if (!ck_validHostIp(hostIp)) {   // metadata could be tampered on disk — re-validate before remote ops
        emit logMessage("WARN", "[Checkpoint] restore aborted — checkpoint host is not a valid IP: " + hostIp.left(48));
        return false;
    }
    // storagePath also goes into scp; confirm it still lives under our storage root
    // (collapse any ../ first) so tampered metadata can't redirect the copy.
    if (!QDir::cleanPath(c.storagePath).startsWith(QDir::cleanPath(m_storageRoot) + "/")) {
        emit logMessage("WARN", "[Checkpoint] restore aborted — storage path outside root: " + c.storagePath.left(80));
        return false;
    }
    if (c.method == CheckpointMethod::TIMESHIFT) {
        QString out = runShell(
            QString("ssh %1 'sudo timeshift --restore --skip-grub --yes' 2>&1 | tail -10").arg("root@" + hostIp),
            600000);
        return out.contains("complete", Qt::CaseInsensitive);
    }
    if (c.method == CheckpointMethod::FILE_BACKUP) {
        runShell(QString("scp %1/etc.tar.gz root@%2:/tmp/restore.tar.gz").arg(c.storagePath, hostIp), 120000);
        runShell(QString("ssh root@%1 'sudo tar -xzf /tmp/restore.tar.gz -C / && rm /tmp/restore.tar.gz'").arg(hostIp), 60000);
        return true;
    }
    return false;
}

bool CheckpointEngine::restoreWindowsHost(const Checkpoint& c)
{
    if (!ck_validHostIp(c.hostName)) {   // metadata could be tampered on disk — re-validate before remote ops
        emit logMessage("WARN", "[Checkpoint] restore aborted — checkpoint host is not a valid IP: " + c.hostName.left(48));
        return false;
    }
    QString psCmd = "Restore-Computer -RestorePoint (Get-ComputerRestorePoint | Select-Object -Last 1).SequenceNumber";
    QString out = runShell(
        QString("psexec \\\\%1 -s -nobanner powershell.exe -Command \"%2\" 2>&1 | tail -5")
            .arg(c.hostName, psCmd), 60000);
    return !out.contains("error", Qt::CaseInsensitive);
}

bool CheckpointEngine::restoreCheckpoint(const QString& checkpointId)
{
    Checkpoint c;
    {
        QMutexLocker lk(&m_mutex);
        if (!m_checkpoints.contains(checkpointId)) {
            emit checkpointFailed("checkpoint id not found: " + checkpointId);
            return false;
        }
        c = m_checkpoints[checkpointId];
    }
    emit logMessage("CRIT",
        QString("[Checkpoint] *** RESTORE INITIATED *** id=%1 host=%2 reason='%3'")
            .arg(c.id, c.hostId, c.reason));
    bool ok = false;
    switch (c.type) {
        case CheckpointType::FIREWALL_SELF: ok = restoreFirewallSelf(c); break;
        case CheckpointType::LINUX_HOST:    ok = restoreLinuxHost(c); break;
        case CheckpointType::WINDOWS_HOST:  ok = restoreWindowsHost(c); break;
        default: ok = false;
    }
    if (ok) {
        QMutexLocker lk(&m_mutex);
        m_checkpoints[c.id].wasRestored = true;
        m_checkpoints[c.id].restoredAt = QDateTime::currentDateTimeUtc();
        c.wasRestored = true;
        c.restoredAt = m_checkpoints[c.id].restoredAt;
        lk.unlock();
        saveCheckpointMetadata(m_checkpoints[c.id]);
        emit checkpointRestored(c);
        if (m_timeline) {
            m_timeline->recordEvent("CheckpointEngine", "checkpoint_restored", "CRITICAL",
                "system", c.hostId,
                QString("Restored from checkpoint %1 (created %2)").arg(c.id, c.createdAt.toString(Qt::ISODate)));
        }
    } else {
        emit checkpointFailed(QString("restore failed for %1").arg(c.id));
    }
    return ok;
}

bool CheckpointEngine::deleteCheckpoint(const QString& checkpointId)
{
    QMutexLocker lk(&m_mutex);
    if (!m_checkpoints.contains(checkpointId)) return false;
    Checkpoint c = m_checkpoints.take(checkpointId);
    QDir(c.storagePath).removeRecursively();
    QFile::remove(m_storageRoot + "/index/" + checkpointId + ".json");
    return true;
}

QList<Checkpoint> CheckpointEngine::checkpointsFor(const QString& hostId) const
{
    QMutexLocker lk(&m_mutex);
    QList<Checkpoint> out;
    for (const Checkpoint& c : m_checkpoints) if (c.hostId == hostId) out.append(c);
    std::sort(out.begin(), out.end(), [](const Checkpoint& a, const Checkpoint& b){
        return a.createdAt > b.createdAt;
    });
    return out;
}

QList<Checkpoint> CheckpointEngine::allCheckpoints() const
{
    QMutexLocker lk(&m_mutex);
    return m_checkpoints.values();
}

Checkpoint CheckpointEngine::latestCheckpoint(const QString& hostId) const
{
    QList<Checkpoint> all = checkpointsFor(hostId);
    return all.isEmpty() ? Checkpoint() : all.first();
}

void CheckpointEngine::saveCheckpointMetadata(const Checkpoint& c)
{
    QString idxDir = m_storageRoot + "/index";
    QDir().mkpath(idxDir);
    QJsonObject o;
    o["id"] = c.id;
    o["host_id"] = c.hostId;
    o["host_name"] = c.hostName;
    o["type"] = int(c.type);
    o["method"] = int(c.method);
    o["storage_path"] = c.storagePath;
    o["reason"] = c.reason;
    o["verified"] = c.verified;
    o["was_restored"] = c.wasRestored;
    o["size_bytes"] = c.sizeBytes;
    o["created_at"] = c.createdAt.toString(Qt::ISODate);
    o["restored_at"] = c.restoredAt.toString(Qt::ISODate);
    o["package_count"] = c.packageInventory.size();
    o["service_count"] = c.serviceInventory.size();
    o["file_hash_count"] = c.fileHashInventory.size();
    o["tracked_dirs"] = QJsonArray::fromStringList(c.trackedDirs);
    QFile f(idxDir + "/" + c.id + ".json");
    if (f.open(QFile::WriteOnly | QFile::Truncate)) {
        f.write(QJsonDocument(o).toJson(QJsonDocument::Indented));
        f.close();
    }
}

void CheckpointEngine::loadAllMetadata()
{
    QString idxDir = m_storageRoot + "/index";
    QDir d(idxDir);
    QStringList files = d.entryList({"*.json"}, QDir::Files);
    for (const QString& fn : files) {
        QFile f(idxDir + "/" + fn);
        if (!f.open(QFile::ReadOnly)) continue;
        QJsonObject o = QJsonDocument::fromJson(f.readAll()).object();
        f.close();
        Checkpoint c;
        c.id = o.value("id").toString();
        c.hostId = o.value("host_id").toString();
        c.hostName = o.value("host_name").toString();
        c.type = CheckpointType(o.value("type").toInt());
        c.method = CheckpointMethod(o.value("method").toInt());
        c.storagePath = o.value("storage_path").toString();
        c.reason = o.value("reason").toString();
        c.verified = o.value("verified").toBool();
        c.wasRestored = o.value("was_restored").toBool();
        c.sizeBytes = (qint64)o.value("size_bytes").toDouble();
        c.createdAt = QDateTime::fromString(o.value("created_at").toString(), Qt::ISODate);
        c.restoredAt = QDateTime::fromString(o.value("restored_at").toString(), Qt::ISODate);
        for (const QJsonValue& v : o.value("tracked_dirs").toArray()) c.trackedDirs.append(v.toString());
        QMutexLocker lk(&m_mutex);
        m_checkpoints[c.id] = c;
    }
    emit logMessage("INFO", QString("[Checkpoint] Loaded %1 existing checkpoints from %2").arg(files.size()).arg(idxDir));
}

QVariantMap CheckpointEngine::stats() const
{
    QMutexLocker lk(&m_mutex);
    QVariantMap m;
    m["total_checkpoints"] = m_checkpoints.size();
    QSet<QString> hosts;
    int restored = 0;
    qint64 totalBytes = 0;
    for (const Checkpoint& c : m_checkpoints) {
        hosts.insert(c.hostId);
        if (c.wasRestored) restored++;
        totalBytes += c.sizeBytes;
    }
    m["unique_hosts"]      = hosts.size();
    m["restored"]          = restored;
    m["total_size_bytes"]  = (qulonglong)totalBytes;
    m["timeshift_available"] = m_timeshiftOk;
    m["btrfs_available"]    = m_btrfsOk;
    m["lvm_available"]      = m_lvmOk;
    m["max_per_host"]       = m_maxPerHost;
    m["auto_on_boot"]       = m_autoOnBoot;
    m["storage_root"]       = m_storageRoot;
    return m;
}
