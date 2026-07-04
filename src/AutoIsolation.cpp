#include "AutoIsolation.h"
#include "FirewallEngine.h"
#include "CheckpointEngine.h"
#include "ForensicTimeline.h"
#include <QProcess>
#include <QHostAddress>
#include <QMutexLocker>
#include <QUuid>
#include <QRegularExpression>

AutoIsolation::AutoIsolation(QObject* parent) : QObject(parent) {}
AutoIsolation::~AutoIsolation() { stop(); }

void AutoIsolation::setFirewallEngine(FirewallEngine* fw) { m_fw = fw; }
void AutoIsolation::setDeviceController(DeviceController* dc) { m_devCtrl = dc; }
void AutoIsolation::setCheckpointEngine(CheckpointEngine* ck) { m_checkpoint = ck; }
void AutoIsolation::setForensicTimeline(ForensicTimeline* t) { m_timeline = t; }
void AutoIsolation::setHomeNetwork(const QString& cidr) { m_homeNetwork = cidr; }
void AutoIsolation::setAutoRestoreEnabled(bool e) { m_autoRestoreEnabled = e; }
void AutoIsolation::setAutoRestoreThreshold(double t) { m_autoRestoreThreshold = t; }

void AutoIsolation::start()
{
    if (m_running) return;
    m_running = true;
    runShell("nft add table inet sentinel_iso 2>/dev/null", 3000);
    runShell("nft add chain inet sentinel_iso forward { type filter hook forward priority -10 \\; } 2>/dev/null", 3000);
    runShell("nft add chain inet sentinel_iso input   { type filter hook input   priority -10 \\; } 2>/dev/null", 3000);
    runShell("nft add chain inet sentinel_iso output  { type filter hook output  priority -10 \\; } 2>/dev/null", 3000);
    emit logMessage("INFO",
        QString("[AutoIsolation] Started home_net=%1 auto_restore=%2 restore_threshold=%3")
            .arg(m_homeNetwork)
            .arg(m_autoRestoreEnabled ? "yes" : "no")
            .arg(m_autoRestoreThreshold));
}

void AutoIsolation::stop() { m_running = false; }
bool AutoIsolation::isRunning() const { return m_running; }

QString AutoIsolation::runShell(const QString& cmd, int timeoutMs) const
{
    QProcess p;
    p.setProcessChannelMode(QProcess::MergedChannels);
    p.start("bash", {"-c", cmd});
    p.waitForFinished(timeoutMs);
    return QString::fromUtf8(p.readAll());
}

QString AutoIsolation::applyNftIsolation(const QString& deviceIp, IsolationMode mode)
{
    QString comment = QString("sentinel_iso_%1").arg(deviceIp).replace(".", "_");
    QStringList rules;
    switch (mode) {
        case IsolationMode::LAN_ONLY:
            rules << QString("nft add rule inet sentinel_iso forward ip saddr %1 ip daddr != %2 drop comment \\\"%3\\\"")
                .arg(deviceIp, m_homeNetwork, comment);
            rules << QString("nft add rule inet sentinel_iso forward ip daddr %1 ip saddr != %2 drop comment \\\"%3\\\"")
                .arg(deviceIp, m_homeNetwork, comment);
            break;
        case IsolationMode::FULL_ISOLATION:
            rules << QString("nft add rule inet sentinel_iso forward ip saddr %1 drop comment \\\"%2\\\"")
                .arg(deviceIp, comment);
            rules << QString("nft add rule inet sentinel_iso forward ip daddr %1 drop comment \\\"%2\\\"")
                .arg(deviceIp, comment);
            break;
        case IsolationMode::BLOCK_ALL:
            rules << QString("nft add rule inet sentinel_iso input  ip saddr %1 drop comment \\\"%2\\\"")
                .arg(deviceIp, comment);
            rules << QString("nft add rule inet sentinel_iso forward ip saddr %1 drop comment \\\"%2\\\"")
                .arg(deviceIp, comment);
            rules << QString("nft add rule inet sentinel_iso forward ip daddr %1 drop comment \\\"%2\\\"")
                .arg(deviceIp, comment);
            break;
        case IsolationMode::QUARANTINE_VLAN:
            break;
    }
    QStringList applied;
    for (const QString& cmd : rules) {
        QString out = runShell(cmd, 3000);
        if (!out.contains("Error", Qt::CaseInsensitive)) applied.append(cmd);
    }
    return applied.join(" ; ");
}

bool AutoIsolation::removeNftIsolation(const QString& deviceIp)
{
    QString comment = QString("sentinel_iso_%1").arg(deviceIp).replace(".", "_");
    QString listOut = runShell(QString("nft -a list table inet sentinel_iso 2>/dev/null"), 5000);
    QStringList lines = listOut.split('\n');
    for (const QString& line : lines) {
        if (line.contains(comment)) {
            QRegularExpression handleRe(R"(handle (\d+))");
            auto m = handleRe.match(line);
            if (m.hasMatch()) {
                int handle = m.captured(1).toInt();
                if (line.contains("forward")) runShell(QString("nft delete rule inet sentinel_iso forward handle %1").arg(handle), 3000);
                else if (line.contains("input")) runShell(QString("nft delete rule inet sentinel_iso input handle %1").arg(handle), 3000);
                else if (line.contains("output")) runShell(QString("nft delete rule inet sentinel_iso output handle %1").arg(handle), 3000);
            }
        }
    }
    return true;
}

QString AutoIsolation::isolateDevice(const QString& deviceIp, IsolationMode mode,
                                      IsolationReason reason, const QString& sourceEngine,
                                      const QString& severity, const QString& description)
{
    // Hardening: deviceIp ends up in nft commands executed via bash -c. Even
    // though it normally comes from internal detection, validate it is a real
    // IP address before it touches a shell — a non-IP string here could smuggle
    // shell metacharacters into the command. Reject anything that isn't a clean
    // IPv4/IPv6 literal.
    if (QHostAddress(deviceIp).isNull()) {
        emit logMessage("WARN",
            QString("[AutoIsolation] refused to isolate '%1' — not a valid IP address")
                .arg(deviceIp.left(64)));
        return QString();
    }
    {
        QMutexLocker lk(&m_mutex);
        if (m_active.contains(deviceIp)) {
            return m_active[deviceIp].id;
        }
    }
    IsolationRecord r;
    r.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
    r.deviceIp = deviceIp;
    r.mode = mode;
    r.reason = reason;
    r.sourceEngine = sourceEngine;
    r.severityWhenIsolated = severity;
    r.triggerDescription = description;
    r.isolatedAt = QDateTime::currentDateTimeUtc();
    r.active = true;
    r.nftRule = applyNftIsolation(deviceIp, mode);

    {
        QMutexLocker lk(&m_mutex);
        m_active[deviceIp] = r;
        m_history.append(r);
        while (m_history.size() > 1000) m_history.removeFirst();
        m_totalIsolations++;
    }

    emit deviceIsolated(r);
    emit logMessage("CRIT",
        QString("[AutoIsolation] *** ISOLATED *** ip=%1 mode=%2 reason=%3 source=%4 severity=%5")
            .arg(deviceIp).arg(int(mode)).arg(int(reason))
            .arg(sourceEngine, severity));

    if (m_timeline) {
        m_timeline->recordEvent("AutoIsolation", "device_isolated", "CRITICAL",
            sourceEngine, deviceIp,
            QString("Isolated mode=%1 reason='%2' from %3").arg(int(mode)).arg(description, sourceEngine));
    }

    if (m_autoRestoreEnabled && m_checkpoint) {
        bool shouldRestore = (severity == "CRITICAL") ||
                             (severity == "HIGH" && (reason == IsolationReason::RANSOMWARE_BEHAVIOR ||
                                                      reason == IsolationReason::POLYMORPHIC_MALWARE ||
                                                      reason == IsolationReason::MEMORY_ROOTKIT));
        if (shouldRestore) {
            triggerCheckpointRestore(deviceIp);
        }
    }
    return r.id;
}

bool AutoIsolation::releaseDevice(const QString& deviceIp, const QString& releasedBy)
{
    QMutexLocker lk(&m_mutex);
    if (!m_active.contains(deviceIp)) return false;
    IsolationRecord r = m_active.take(deviceIp);
    r.active = false;
    r.releasedAt = QDateTime::currentDateTimeUtc();
    r.releasedBy = releasedBy;
    lk.unlock();
    removeNftIsolation(deviceIp);
    {
        QMutexLocker lk2(&m_mutex);
        for (IsolationRecord& h : m_history) {
            if (h.id == r.id) {
                h.active = false;
                h.releasedAt = r.releasedAt;
                h.releasedBy = releasedBy;
                break;
            }
        }
    }
    emit deviceReleased(r);
    emit logMessage("INFO",
        QString("[AutoIsolation] released ip=%1 by=%2 (was isolated for %3 minutes)")
            .arg(deviceIp, releasedBy)
            .arg(r.isolatedAt.secsTo(r.releasedAt) / 60));
    if (m_timeline) {
        m_timeline->recordEvent("AutoIsolation", "device_released", "INFO",
            releasedBy, deviceIp, "Isolation lifted");
    }
    return true;
}

bool AutoIsolation::triggerCheckpointRestore(const QString& deviceIp)
{
    if (!m_checkpoint) {
        emit logMessage("WARN", "[AutoIsolation] CheckpointEngine not configured - cannot auto-restore");
        return false;
    }
    QString hostId;
    QString hostType = "linux";
    if (deviceIp == "127.0.0.1" || deviceIp == "firewall-self") {
        hostId = "firewall-self";
        hostType = "firewall";
    } else {
        hostId = "linux-" + deviceIp;
    }
    Checkpoint latest = m_checkpoint->latestCheckpoint(hostId);
    if (latest.id.isEmpty()) {
        Checkpoint winLatest = m_checkpoint->latestCheckpoint("windows-" + deviceIp);
        if (!winLatest.id.isEmpty()) latest = winLatest;
    }
    if (latest.id.isEmpty()) {
        emit logMessage("WARN",
            QString("[AutoIsolation] No checkpoint found for %1 - cannot auto-restore").arg(deviceIp));
        return false;
    }
    emit logMessage("CRIT",
        QString("[AutoIsolation] *** AUTO-RESTORE TRIGGERED *** ip=%1 to checkpoint=%2 (created %3)")
            .arg(deviceIp, latest.id, latest.createdAt.toString(Qt::ISODate)));
    bool ok = m_checkpoint->restoreCheckpoint(latest.id);
    if (ok) {
        QMutexLocker lk(&m_mutex);
        m_totalRestores++;
        if (m_active.contains(deviceIp)) {
            m_active[deviceIp].restoreCheckpointTriggered = true;
            m_active[deviceIp].triggeredCheckpointId = latest.id;
            m_active[deviceIp].triggeredRestoreId = QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
        }
        lk.unlock();
        emit restoreTriggered(deviceIp, latest.id);
    }
    return ok;
}

bool AutoIsolation::isIsolated(const QString& deviceIp) const
{
    QMutexLocker lk(&m_mutex);
    return m_active.contains(deviceIp) && m_active[deviceIp].active;
}

QList<IsolationRecord> AutoIsolation::activeIsolations() const
{
    QMutexLocker lk(&m_mutex);
    return m_active.values();
}

QList<IsolationRecord> AutoIsolation::allIsolations(int limit) const
{
    QMutexLocker lk(&m_mutex);
    if (m_history.size() <= limit) return m_history;
    return m_history.mid(m_history.size() - limit);
}

void AutoIsolation::onThreatDetected(const QString& deviceIp, const QString& sourceEngine,
                                       const QString& severity, const QString& description,
                                       IsolationReason reason)
{
    if (severity != "CRITICAL" && severity != "HIGH") return;
    IsolationMode mode = IsolationMode::LAN_ONLY;
    if (reason == IsolationReason::RANSOMWARE_BEHAVIOR ||
        reason == IsolationReason::C2_BEACON ||
        reason == IsolationReason::MEMORY_ROOTKIT) mode = IsolationMode::FULL_ISOLATION;
    if (reason == IsolationReason::OT_DANGEROUS_COMMAND) mode = IsolationMode::BLOCK_ALL;
    isolateDevice(deviceIp, mode, reason, sourceEngine, severity, description);
}

QVariantMap AutoIsolation::stats() const
{
    QMutexLocker lk(&m_mutex);
    QVariantMap m;
    m["active_isolations"]   = m_active.size();
    m["total_isolations"]    = (qulonglong)m_totalIsolations;
    m["total_restores"]      = (qulonglong)m_totalRestores;
    m["auto_restore_enabled"]= m_autoRestoreEnabled;
    m["restore_threshold"]   = m_autoRestoreThreshold;
    m["home_network"]        = m_homeNetwork;
    return m;
}
