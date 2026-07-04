// ============================================================================
//  SentinelFirewall v9.9
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================
#include "DeviceController.h"
#include "FirewallEngine.h"
#include "ForensicTimeline.h"
#include "PostExploitLogger.h"
#include "XDREngine.h"

#include <QMutexLocker>
#include <QHostAddress>
#include <QProcess>
#include <QFile>
#include <QFileInfo>
#include <QDir>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QRegularExpression>


DeviceController::DeviceController(QObject* parent) : QObject(parent)
{
    m_expiryTimer = new QTimer(this);
    connect(m_expiryTimer, &QTimer::timeout, this, &DeviceController::onExpiryTimer);
}

DeviceController::~DeviceController() { stop(); }

void DeviceController::setFirewallEngine(FirewallEngine* fw)        { m_fw = fw; }
void DeviceController::setForensicTimeline(ForensicTimeline* t)      { m_timeline = t; }
void DeviceController::setPostExploitLogger(PostExploitLogger* p)    { m_postExploit = p; }
void DeviceController::setXDREngine(XDREngine* x)                    { m_xdr = x; }

void DeviceController::setStatePath(const QString& path)              { m_statePath = path; }
void DeviceController::setExpiryCheckIntervalSec(int s)                { m_expiryCheckSec = s; }
void DeviceController::setSSHKeyPath(const QString& path)              { m_sshKeyPath = path; }
void DeviceController::setLanCIDR(const QString& cidr) {
    // Validate at config time: BLOCK_INTERNET_ONLY installs `ip daddr != m_lanCIDR
    // drop`, so an empty or overly-broad (/0) CIDR makes the drop never match —
    // a silent fail-open where a "quarantined" device still reaches the internet.
    QPair<QHostAddress,int> sub = QHostAddress::parseSubnet(cidr);
    if (sub.first.isNull() || sub.second <= 0) {
        emit logMessage("WARN", QString("[DeviceCtrl] rejected invalid/overbroad LAN CIDR '%1' "
                                         "— keeping %2").arg(cidr, m_lanCIDR));
        return;
    }
    m_lanCIDR = cidr;
}
void DeviceController::setQuarantineVLAN(const QString& vlan)          { m_quarantineVlan = vlan; }
void DeviceController::setHoneypotRedirectIP(const QString& ip)        { m_honeypotRedirectIP = ip; }
void DeviceController::setManagedSwitchTarget(const QString& host, const QString& community)
{
    m_switchHost = host;
    m_switchCommunity = community;
}

bool DeviceController::isRunning() const { return m_running; }


QString DeviceController::runCmd(const QString& cmd, const QStringList& args, int timeoutMs, bool* ok)
{
    if (ok) *ok = false;
    QProcess p;
    p.start(cmd, args);
    if (!p.waitForStarted(qMin(timeoutMs, 3000))) {
        // Binary missing / not in PATH / fork failed — HARD failure, never "success".
        return QStringLiteral("Error: failed to start %1").arg(cmd);
    }
    const bool finished = p.waitForFinished(timeoutMs);
    QString out = QString::fromUtf8(p.readAllStandardOutput() + p.readAllStandardError());
    if (!finished) {
        p.kill(); p.waitForFinished(500);
        return out + QStringLiteral("\nError: timeout");
    }
    if (ok) *ok = (p.exitStatus() == QProcess::NormalExit && p.exitCode() == 0);
    return out;
}


bool DeviceController::ensureNftTable()
{
    if (m_nftTableReady) return true;
    runCmd("nft", {"add", "table", "inet", "sentinel_lockdown"});
    runCmd("nft", {"add", "chain", "inet", "sentinel_lockdown", "input",
                    "{", "type", "filter", "hook", "input", "priority", "-1", ";", "}"});
    runCmd("nft", {"add", "chain", "inet", "sentinel_lockdown", "forward",
                    "{", "type", "filter", "hook", "forward", "priority", "-1", ";", "}"});
    runCmd("nft", {"add", "chain", "inet", "sentinel_lockdown", "output",
                    "{", "type", "filter", "hook", "output", "priority", "-1", ";", "}"});
    QString verify = runCmd("nft", {"list", "table", "inet", "sentinel_lockdown"});
    m_nftTableReady = verify.contains("sentinel_lockdown");
    return m_nftTableReady;
}


bool DeviceController::nftAddBlock(const QString& ip, ControlMode mode, QStringList& handlesOut)
{
    QHostAddress addr(ip);
    if (addr.isNull()) return false;
    ensureNftTable();
    handlesOut.clear();
    QStringList chains;
    bool blockInternet = (mode == ControlMode::BLOCK_ALL ||
                          mode == ControlMode::BLOCK_INTERNET_ONLY);
    bool blockLan      = (mode == ControlMode::BLOCK_ALL ||
                          mode == ControlMode::BLOCK_LAN_ONLY);
    bool redirect      = (mode == ControlMode::REDIRECT_TO_HONEYPOT);

    if (redirect && !m_honeypotRedirectIP.isEmpty()) {
        runCmd("nft", {"add", "rule", "inet", "sentinel_lockdown", "forward",
                       "ip", "saddr", ip, "ip", "daddr", "!=", m_honeypotRedirectIP,
                       "counter", "drop"});
        handlesOut.append("redirect");
        return true;
    }
    // Success requires a real exit-0 from nft, not merely the absence of the word
    // "Error" in output (which a missing binary / nonzero-silent exit would pass —
    // the fail-open that made quarantine() report containment with no rule).
    if (blockInternet) {
        bool ok = false;
        QString out = runCmd("nft", {"add", "rule", "inet", "sentinel_lockdown", "forward",
                                       "ip", "saddr", ip, "ip", "daddr", "!=", m_lanCIDR,
                                       "counter", "drop"}, 5000, &ok);
        if (ok && !out.contains("Error")) handlesOut.append("internet-forward");
    }
    if (blockLan) {
        bool ok1 = false, ok2 = false;
        QString out1 = runCmd("nft", {"add", "rule", "inet", "sentinel_lockdown", "forward",
                                        "ip", "saddr", ip, "counter", "drop"}, 5000, &ok1);
        if (ok1 && !out1.contains("Error")) handlesOut.append("all-forward");
        QString out2 = runCmd("nft", {"add", "rule", "inet", "sentinel_lockdown", "input",
                                        "ip", "saddr", ip, "counter", "drop"}, 5000, &ok2);
        if (ok2 && !out2.contains("Error")) handlesOut.append("all-input");
    }
    return !handlesOut.isEmpty();
}


bool DeviceController::nftAddMacBlock(const QString& mac, QStringList& handlesOut)
{
    handlesOut.clear();
    // Validate the MAC before handing it to nft — a malformed MAC (from spoofed
    // ARP/DHCP telemetry) otherwise makes nft reject the rule while the engine
    // still reports the device quarantined (fail-open).
    static const QRegularExpression kMac(QStringLiteral("^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$"));
    if (!kMac.match(mac).hasMatch()) return false;
    ensureNftTable();
    bool ok1 = false, ok2 = false;
    QString out = runCmd("nft", {"add", "rule", "inet", "sentinel_lockdown", "input",
                                   "ether", "saddr", mac, "counter", "drop"}, 5000, &ok1);
    if (ok1 && !out.contains("Error")) handlesOut.append("mac-input");
    QString out2 = runCmd("nft", {"add", "rule", "inet", "sentinel_lockdown", "forward",
                                    "ether", "saddr", mac, "counter", "drop"}, 5000, &ok2);
    if (ok2 && !out2.contains("Error")) handlesOut.append("mac-forward");
    return !handlesOut.isEmpty();
}


bool DeviceController::nftRemoveHandles(const QStringList& handles)
{
    if (handles.isEmpty()) return true;
    QString rules = runCmd("nft", {"-a", "list", "table", "inet", "sentinel_lockdown"});
    QStringList lines = rules.split('\n');
    int removed = 0;
    for (const QString& line : lines) {
        bool relevant = false;
        for (const QString& tag : handles) {
            if (tag == "mac-input" || tag == "mac-forward" ||
                tag == "all-forward" || tag == "all-input" ||
                tag == "internet-forward" || tag == "redirect") {
                relevant = true; break;
            }
        }
        if (!relevant) continue;
        int hIdx = line.indexOf("# handle ");
        if (hIdx < 0) continue;
        QString handle = line.mid(hIdx + 9).trimmed();
        if (handle.isEmpty()) continue;
        QString chain;
        if (line.contains("input"))   chain = "input";
        else if (line.contains("forward")) chain = "forward";
        else if (line.contains("output"))  chain = "output";
        else continue;
        runCmd("nft", {"delete", "rule", "inet", "sentinel_lockdown", chain,
                       "handle", handle});
        removed++;
    }
    Q_UNUSED(removed);
    return true;
}


QString DeviceController::resolveInterfaceForIp(const QString& ip)
{
    QString out = runCmd("ip", {"-o", "route", "get", ip});
    QRegularExpression re("dev\\s+(\\S+)");
    auto m = re.match(out);
    if (m.hasMatch()) return m.captured(1);
    return "eth0";
}


bool DeviceController::tcThrottleAdd(const QString& ip, int kbps, QStringList& handlesOut)
{
    QString iface = resolveInterfaceForIp(ip);
    runCmd("tc", {"qdisc", "add", "dev", iface, "root", "handle", "1:", "htb"});
    int classId = (qHash(ip) % 9999) + 100;
    QString classStr = QString("1:%1").arg(classId);
    QString out1 = runCmd("tc", {"class", "add", "dev", iface, "parent", "1:",
                                   "classid", classStr, "htb",
                                   "rate", QString("%1kbit").arg(kbps),
                                   "ceil", QString("%1kbit").arg(kbps)});
    QString out2 = runCmd("tc", {"filter", "add", "dev", iface, "parent", "1:",
                                   "protocol", "ip", "prio", "1", "u32",
                                   "match", "ip", "src", ip + "/32",
                                   "flowid", classStr});
    if (out1.contains("Error") || out2.contains("Error")) {
        return false;
    }
    handlesOut.append(QString("%1:%2").arg(iface, classStr));
    return true;
}


bool DeviceController::tcRemoveThrottle(const QStringList& handles)
{
    for (const QString& h : handles) {
        QStringList parts = h.split(':', Qt::KeepEmptyParts);
        if (parts.size() < 2) continue;
        QString iface = parts[0];
        runCmd("tc", {"class", "del", "dev", iface, "classid", parts.mid(1).join(':')});
    }
    return true;
}


bool DeviceController::moveToVlan(const QString& macOrIp, const QString& vlan)
{
    Q_UNUSED(macOrIp); Q_UNUSED(vlan);
    if (m_switchHost.isEmpty() || m_switchCommunity.isEmpty()) return false;
    emit logMessage("INFO",
        QString("[DeviceCtrl] VLAN move requested - switch=%1 (SNMP integration in roadmap)")
            .arg(m_switchHost));
    return false;
}


bool DeviceController::sshExec(const QString& ip, const QString& cmd, QString& output, int timeoutMs)
{
    QProcess p;
    QStringList args = {
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=5",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "UserKnownHostsFile=/var/lib/sentinel/known_hosts"
    };
    if (QFile::exists(m_sshKeyPath)) {
        args << "-i" << m_sshKeyPath;
    }
    args << QString("sentinel@%1").arg(ip);
    args << cmd;
    p.start("ssh", args);
    p.waitForFinished(timeoutMs);
    output = QString::fromUtf8(p.readAllStandardOutput() + p.readAllStandardError());
    return p.exitCode() == 0;
}


bool DeviceController::quarantine(const QString& ip, const QString& reason, int durationMin,
                                   ControlMode mode, ControlReason reasonCode)
{
    QHostAddress addr(ip);
    if (addr.isNull()) return false;
    QStringList nftHandles;
    if (!nftAddBlock(ip, mode, nftHandles)) {
        emit logMessage("WARN", QString("[DeviceCtrl] nft quarantine failed for %1").arg(ip));
        return false;
    }
    QMutexLocker lk(&m_mutex);
    DeviceControlRecord& r = m_records[ip];
    r.previousState = r.state;
    r.ip = ip;
    r.state = DeviceState::QUARANTINED;
    r.mode = mode;
    r.reason = reason;
    r.reasonCode = reasonCode;
    r.appliedBy = "DeviceController";
    r.appliedAt = QDateTime::currentDateTimeUtc();
    r.expiresAt = r.appliedAt.addSecs(durationMin * 60);
    r.nftHandles = nftHandles;
    r.history.append(QString("%1 QUARANTINE [%2]: %3")
        .arg(r.appliedAt.toString(Qt::ISODate), modeToString(mode), reason));
    m_quarantineCount++;
    DeviceControlRecord snap = r;
    lk.unlock();

    savePersistentState();
    emit deviceStateChanged(ip, DeviceState::QUARANTINED);
    emit quarantineApplied(snap);
    emit logMessage("CRIT",
        QString("[DeviceCtrl] %1 QUARANTINED [%2] for %3 min - %4 (rules=%5)")
            .arg(ip, modeToString(mode)).arg(durationMin).arg(reason)
            .arg(nftHandles.size()));
    recordToTimeline(snap, "quarantine");
    forwardToXDR(snap, "quarantine");
    return true;
}


bool DeviceController::isolate(const QString& ip, const QString& reason, ControlReason reasonCode)
{
    QHostAddress addr(ip);
    if (addr.isNull()) return false;
    QStringList nftHandles;
    if (!nftAddBlock(ip, ControlMode::BLOCK_ALL, nftHandles)) return false;
    QMutexLocker lk(&m_mutex);
    DeviceControlRecord& r = m_records[ip];
    r.previousState = r.state;
    r.ip = ip;
    r.state = DeviceState::ISOLATED;
    r.mode = ControlMode::BLOCK_ALL;
    r.reason = reason;
    r.reasonCode = reasonCode;
    r.appliedBy = "DeviceController";
    r.appliedAt = QDateTime::currentDateTimeUtc();
    r.expiresAt = QDateTime();
    r.nftHandles = nftHandles;
    r.history.append(QString("%1 ISOLATE: %2").arg(r.appliedAt.toString(Qt::ISODate), reason));
    m_isolatedCount++;
    DeviceControlRecord snap = r;
    lk.unlock();

    savePersistentState();
    emit deviceStateChanged(ip, DeviceState::ISOLATED);
    emit logMessage("CRIT", QString("[DeviceCtrl] %1 ISOLATED - %2").arg(ip, reason));
    recordToTimeline(snap, "isolate");
    forwardToXDR(snap, "isolate");
    return true;
}


bool DeviceController::throttle(const QString& ip, int kbps, const QString& reason)
{
    QHostAddress addr(ip);
    if (addr.isNull()) return false;
    QStringList tcHandles;
    if (!tcThrottleAdd(ip, kbps, tcHandles)) {
        emit logMessage("WARN",
            QString("[DeviceCtrl] tc throttle failed for %1 (need root + tc installed)").arg(ip));
        return false;
    }
    QMutexLocker lk(&m_mutex);
    DeviceControlRecord& r = m_records[ip];
    r.previousState = r.state;
    r.ip = ip;
    r.state = DeviceState::THROTTLED;
    r.mode = ControlMode::BANDWIDTH_LIMIT;
    r.bandwidthKbps = kbps;
    r.reason = reason;
    r.appliedBy = "DeviceController";
    r.appliedAt = QDateTime::currentDateTimeUtc();
    r.tcHandles = tcHandles;
    r.history.append(QString("%1 THROTTLE %2kbps: %3")
        .arg(r.appliedAt.toString(Qt::ISODate)).arg(kbps).arg(reason));
    m_throttleCount++;
    DeviceControlRecord snap = r;
    lk.unlock();

    savePersistentState();
    emit deviceStateChanged(ip, DeviceState::THROTTLED);
    emit logMessage("WARN",
        QString("[DeviceCtrl] %1 THROTTLED to %2kbps - %3").arg(ip).arg(kbps).arg(reason));
    recordToTimeline(snap, "throttle");
    return true;
}


bool DeviceController::restore(const QString& ip)
{
    QMutexLocker lk(&m_mutex);
    if (!m_records.contains(ip)) return false;
    DeviceControlRecord& r = m_records[ip];
    if (r.state == DeviceState::NORMAL) return true;
    QStringList nftH = r.nftHandles;
    QStringList tcH = r.tcHandles;
    DeviceState prev = r.state;
    r.previousState = r.state;
    r.state = DeviceState::NORMAL;
    r.nftHandles.clear();
    r.tcHandles.clear();
    r.history.append(QString("%1 RESTORE from %2")
        .arg(QDateTime::currentDateTimeUtc().toString(Qt::ISODate))
        .arg(stateToString(prev)));
    m_restoreCount++;
    DeviceControlRecord snap = r;
    lk.unlock();

    if (!nftH.isEmpty()) nftRemoveHandles(nftH);
    if (!tcH.isEmpty()) tcRemoveThrottle(tcH);
    savePersistentState();
    emit deviceStateChanged(ip, DeviceState::NORMAL);
    emit deviceRestored(ip);
    emit logMessage("INFO", QString("[DeviceCtrl] %1 restored to normal").arg(ip));
    recordToTimeline(snap, "restore");
    return true;
}


int DeviceController::restoreAll(const QString& reason)
{
    QStringList ips;
    {
        QMutexLocker lk(&m_mutex);
        for (auto it = m_records.constBegin(); it != m_records.constEnd(); ++it) {
            if (it.value().state != DeviceState::NORMAL) ips.append(it.key());
        }
    }
    int n = 0;
    for (const QString& ip : ips) if (restore(ip)) n++;
    emit logMessage("INFO",
        QString("[DeviceCtrl] Bulk restore: %1 devices - %2").arg(n).arg(reason));
    return n;
}


bool DeviceController::investigate(const QString& ip)
{
    QMutexLocker lk(&m_mutex);
    DeviceControlRecord& r = m_records[ip];
    if (r.ip.isEmpty()) r.ip = ip;
    r.previousState = r.state;
    r.state = DeviceState::INVESTIGATING;
    r.appliedAt = QDateTime::currentDateTimeUtc();
    r.history.append(QString("%1 INVESTIGATE")
        .arg(r.appliedAt.toString(Qt::ISODate)));
    DeviceControlRecord snap = r;
    lk.unlock();
    savePersistentState();
    emit deviceStateChanged(ip, DeviceState::INVESTIGATING);
    emit logMessage("INFO", QString("[DeviceCtrl] %1 marked for investigation").arg(ip));
    recordToTimeline(snap, "investigate");
    return true;
}


bool DeviceController::quarantineByMAC(const QString& mac, const QString& reason, int durationMin)
{
    QStringList nftHandles;
    if (!nftAddMacBlock(mac, nftHandles)) {
        emit logMessage("WARN", QString("[DeviceCtrl] MAC block failed for %1").arg(mac));
        return false;
    }
    QString key = "mac:" + mac;
    QMutexLocker lk(&m_mutex);
    DeviceControlRecord& r = m_records[key];
    r.mac = mac;
    r.previousState = r.state;
    r.state = DeviceState::QUARANTINED;
    r.mode = ControlMode::BLOCK_ALL;
    r.reason = reason;
    r.appliedAt = QDateTime::currentDateTimeUtc();
    r.expiresAt = r.appliedAt.addSecs(durationMin * 60);
    r.nftHandles = nftHandles;
    r.history.append(QString("%1 MAC_QUARANTINE: %2")
        .arg(r.appliedAt.toString(Qt::ISODate), reason));
    m_quarantineCount++;
    lk.unlock();

    savePersistentState();
    emit logMessage("CRIT",
        QString("[DeviceCtrl] MAC %1 QUARANTINED for %2 min - %3")
            .arg(mac).arg(durationMin).arg(reason));
    return true;
}


int DeviceController::quarantineSubnet(const QString& cidr, const QString& reason)
{
    // Validate the CIDR before handing it to nft, and reject an overly-broad /0
    // (which would blackhole everything). Also require a real exit-0 from nft.
    QPair<QHostAddress, int> sub = QHostAddress::parseSubnet(cidr);
    if (sub.first.isNull() || sub.second <= 0) {
        emit logMessage("WARN", QString("[DeviceCtrl] refused invalid/overbroad subnet: %1").arg(cidr));
        return 0;
    }
    ensureNftTable();
    bool ok = false;
    QString out = runCmd("nft", {"add", "rule", "inet", "sentinel_lockdown", "forward",
                                   "ip", "saddr", cidr, "counter", "drop"}, 5000, &ok);
    if (!ok || out.contains("Error")) return 0;
    emit logMessage("CRIT",
        QString("[DeviceCtrl] SUBNET %1 QUARANTINED - %2").arg(cidr, reason));
    return 1;
}


bool DeviceController::wake(const QString& mac)
{
    return wake(mac, "255.255.255.255");
}


bool DeviceController::wake(const QString& mac, const QString& broadcastIP)
{
    QString out = runCmd("wakeonlan", {"-i", broadcastIP, mac});
    if (out.contains("Sending magic packet")) {
        emit logMessage("INFO",
            QString("[DeviceCtrl] WoL packet sent to %1 via %2").arg(mac, broadcastIP));
        return true;
    }
    QString out2 = runCmd("etherwake", {"-b", "-i", "eth0", mac});
    if (!out2.contains("not found")) {
        emit logMessage("INFO",
            QString("[DeviceCtrl] WoL via etherwake sent to %1").arg(mac));
        return true;
    }
    emit logMessage("WARN",
        QString("[DeviceCtrl] Neither wakeonlan nor etherwake available - cannot wake %1")
            .arg(mac));
    return false;
}


bool DeviceController::restartRemote(const QString& ip)
{
    QString output;
    bool ok = sshExec(ip, "sudo /sbin/reboot", output, 10000);
    {
        QMutexLocker lk(&m_mutex); m_remoteActions++;
    }
    if (ok) {
        emit logMessage("INFO",
            QString("[DeviceCtrl] Remote reboot issued to %1").arg(ip));
    } else {
        emit logMessage("WARN",
            QString("[DeviceCtrl] Remote reboot failed for %1 (need SSH key + sudoer setup): %2")
                .arg(ip, output.left(120)));
    }
    return ok;
}


bool DeviceController::shutdownRemote(const QString& ip)
{
    QString output;
    bool ok = sshExec(ip, "sudo /sbin/shutdown -h +1 'sentinel remote shutdown'", output, 10000);
    {
        QMutexLocker lk(&m_mutex); m_remoteActions++;
    }
    if (ok) {
        emit logMessage("INFO",
            QString("[DeviceCtrl] Remote shutdown scheduled on %1 (+1 min)").arg(ip));
    } else {
        emit logMessage("WARN",
            QString("[DeviceCtrl] Remote shutdown failed for %1: %2")
                .arg(ip, output.left(120)));
    }
    return ok;
}


bool DeviceController::killProcessOnDevice(const QString& ip, int pid)
{
    QString output;
    bool ok = sshExec(ip, QString("sudo kill -9 %1").arg(pid), output, 5000);
    {
        QMutexLocker lk(&m_mutex); m_remoteActions++;
    }
    if (ok) {
        emit logMessage("INFO",
            QString("[DeviceCtrl] Killed PID %1 on %2").arg(pid).arg(ip));
    } else {
        emit logMessage("WARN",
            QString("[DeviceCtrl] kill PID %1 on %2 failed: %3")
                .arg(pid).arg(ip, output.left(120)));
    }
    return ok;
}


bool DeviceController::disableSwitchPort(const QString& macOrIp)
{
    Q_UNUSED(macOrIp);
    if (m_switchHost.isEmpty() || m_switchCommunity.isEmpty()) {
        emit logMessage("WARN",
            "[DeviceCtrl] Switch port disable requires setManagedSwitchTarget()");
        return false;
    }
    emit logMessage("INFO",
        QString("[DeviceCtrl] Switch port disable on %1 - SNMP integration in roadmap")
            .arg(m_switchHost));
    return false;
}


void DeviceController::onExpiryTimer()
{
    if (!m_running) return;
    QStringList toRestore;
    QDateTime now = QDateTime::currentDateTimeUtc();
    {
        QMutexLocker lk(&m_mutex);
        for (auto it = m_records.constBegin(); it != m_records.constEnd(); ++it) {
            const DeviceControlRecord& r = it.value();
            if (r.state == DeviceState::NORMAL) continue;
            if (r.state == DeviceState::ISOLATED) continue;
            if (!r.expiresAt.isValid()) continue;
            if (now >= r.expiresAt) toRestore.append(it.key());
        }
    }
    for (const QString& key : toRestore) {
        // MAC quarantines DO expire now: restore() is key-agnostic and
        // nftRemoveHandles() resolves the mac-input/mac-forward tags. Skipping
        // "mac:" keys here meant a finite-duration MAC quarantine NEVER lifted — a
        // permanent DoS against a legitimate device whose MAC was spoofed into a
        // detection trigger.
        if (restore(key)) {
            m_expiriesProcessed++;
            emit quarantineExpired(key);
            emit logMessage("INFO",
                QString("[DeviceCtrl] Auto-restored %1 (quarantine expired)").arg(key));
        }
    }
}


bool DeviceController::savePersistentState()
{
    QFileInfo fi(m_statePath);
    QDir().mkpath(fi.absolutePath());
    QFile f(m_statePath);
    if (!f.open(QFile::WriteOnly | QFile::Truncate)) return false;
    QJsonArray arr;
    {
        QMutexLocker lk(&m_mutex);
        for (const auto& r : m_records) {
            if (!r.persistent) continue;
            QJsonObject o;
            o["ip"] = r.ip;
            o["mac"] = r.mac;
            o["hostname"] = r.hostname;
            o["state"] = stateToString(r.state);
            o["mode"] = modeToString(r.mode);
            o["reason_code"] = reasonCodeToString(r.reasonCode);
            o["applied_by"] = r.appliedBy;
            o["reason"] = r.reason;
            o["bandwidth_kbps"] = r.bandwidthKbps;
            o["applied_at"] = r.appliedAt.toString(Qt::ISODate);
            o["expires_at"] = r.expiresAt.toString(Qt::ISODate);
            o["nft_handles"] = QJsonArray::fromStringList(r.nftHandles);
            o["tc_handles"] = QJsonArray::fromStringList(r.tcHandles);
            o["history"] = QJsonArray::fromStringList(r.history);
            arr.append(o);
        }
    }
    f.write(QJsonDocument(arr).toJson(QJsonDocument::Indented));
    f.close();
    return true;
}


bool DeviceController::loadPersistentState()
{
    QFile f(m_statePath);
    if (!f.open(QFile::ReadOnly)) return false;
    QJsonDocument doc = QJsonDocument::fromJson(f.readAll());
    f.close();
    if (!doc.isArray()) return false;
    QMutexLocker lk(&m_mutex);
    int loaded = 0;
    for (const QJsonValue& v : doc.array()) {
        QJsonObject o = v.toObject();
        DeviceControlRecord r;
        r.ip = o.value("ip").toString();
        r.mac = o.value("mac").toString();
        r.hostname = o.value("hostname").toString();
        QString st = o.value("state").toString();
        if (st == "QUARANTINED")       r.state = DeviceState::QUARANTINED;
        else if (st == "ISOLATED")     r.state = DeviceState::ISOLATED;
        else if (st == "INVESTIGATING") r.state = DeviceState::INVESTIGATING;
        else if (st == "THROTTLED")    r.state = DeviceState::THROTTLED;
        else                            r.state = DeviceState::NORMAL;
        r.reason = o.value("reason").toString();
        r.appliedBy = o.value("applied_by").toString();
        r.bandwidthKbps = o.value("bandwidth_kbps").toInt();
        r.appliedAt = QDateTime::fromString(o.value("applied_at").toString(), Qt::ISODate);
        r.expiresAt = QDateTime::fromString(o.value("expires_at").toString(), Qt::ISODate);
        for (const QJsonValue& h : o.value("nft_handles").toArray()) r.nftHandles.append(h.toString());
        for (const QJsonValue& h : o.value("tc_handles").toArray())  r.tcHandles.append(h.toString());
        for (const QJsonValue& h : o.value("history").toArray())     r.history.append(h.toString());
        QString key = r.ip.isEmpty() ? "mac:" + r.mac : r.ip;
        m_records[key] = r;
        loaded++;
    }
    lk.unlock();
    emit logMessage("INFO",
        QString("[DeviceCtrl] Loaded %1 persistent records from %2").arg(loaded).arg(m_statePath));
    return true;
}


void DeviceController::start()
{
    if (m_running) return;
    m_running = true;
    ensureNftTable();
    loadPersistentState();
    m_expiryTimer->start(m_expiryCheckSec * 1000);
    emit logMessage("INFO",
        QString("[DeviceCtrl] Started - nft_ready=%1 expiry_check=%2s ssh_key=%3 lan_cidr=%4 records=%5")
            .arg(m_nftTableReady ? "yes" : "no")
            .arg(m_expiryCheckSec)
            .arg(QFile::exists(m_sshKeyPath) ? "configured" : "missing")
            .arg(m_lanCIDR).arg(m_records.size()));
}


void DeviceController::stop()
{
    m_running = false;
    if (m_expiryTimer) m_expiryTimer->stop();
    savePersistentState();
}


QString DeviceController::stateToString(DeviceState s) const
{
    switch (s) {
        case DeviceState::NORMAL:           return "NORMAL";
        case DeviceState::QUARANTINED:      return "QUARANTINED";
        case DeviceState::ISOLATED:         return "ISOLATED";
        case DeviceState::INVESTIGATING:    return "INVESTIGATING";
        case DeviceState::OFFLINE:          return "OFFLINE";
        case DeviceState::THROTTLED:        return "THROTTLED";
        case DeviceState::VLAN_QUARANTINE:  return "VLAN_QUARANTINE";
    }
    return "?";
}

QString DeviceController::reasonCodeToString(ControlReason r) const
{
    switch (r) {
        case ControlReason::MALWARE_DETECTED:      return "MALWARE_DETECTED";
        case ControlReason::C2_BEACON:             return "C2_BEACON";
        case ControlReason::UNAUTHORIZED_ACCESS:   return "UNAUTHORIZED_ACCESS";
        case ControlReason::POLICY_VIOLATION:      return "POLICY_VIOLATION";
        case ControlReason::INCIDENT_RESPONSE:     return "INCIDENT_RESPONSE";
        case ControlReason::DATA_EXFILTRATION:     return "DATA_EXFILTRATION";
        case ControlReason::ADMIN_MANUAL:          return "ADMIN_MANUAL";
        case ControlReason::AUTOMATED_DETECTION:   return "AUTOMATED_DETECTION";
        case ControlReason::INVESTIGATION:         return "INVESTIGATION";
        default:                                    return "OTHER";
    }
}

QString DeviceController::modeToString(ControlMode m) const
{
    switch (m) {
        case ControlMode::BLOCK_ALL:              return "BLOCK_ALL";
        case ControlMode::BLOCK_INTERNET_ONLY:    return "BLOCK_INTERNET_ONLY";
        case ControlMode::BLOCK_LAN_ONLY:         return "BLOCK_LAN_ONLY";
        case ControlMode::BANDWIDTH_LIMIT:        return "BANDWIDTH_LIMIT";
        case ControlMode::REDIRECT_TO_HONEYPOT:   return "REDIRECT_TO_HONEYPOT";
        case ControlMode::VLAN_MOVE:              return "VLAN_MOVE";
    }
    return "?";
}


void DeviceController::forwardToXDR(const DeviceControlRecord& r, const QString& action)
{
    if (!m_xdr) return;
    XDREvent e;
    e.id = QString("devctl-%1-%2").arg(r.ip).arg(QDateTime::currentMSecsSinceEpoch());
    e.sourceEngine = "DeviceController";
    e.eventType    = "device_control";
    e.severity     = (r.state == DeviceState::ISOLATED) ? "HIGH" : "MEDIUM";
    e.srcIp        = r.ip;
    e.hostname     = r.hostname;
    e.mitreTactics    = QStringList() << "Containment";
    e.phase = KillChainPhase::IMPACT;
    e.description = QString("Device %1 [%2] - %3").arg(r.ip, action, r.reason);
    e.ts = QDateTime::currentDateTimeUtc();
    m_xdr->ingestStructuredEvent(e);
}


void DeviceController::recordToTimeline(const DeviceControlRecord& r, const QString& action)
{
    if (!m_timeline) return;
    QHash<QString, QString> meta;
    meta["state"]        = stateToString(r.state);
    meta["mode"]         = modeToString(r.mode);
    meta["reason_code"]  = reasonCodeToString(r.reasonCode);
    meta["applied_by"]   = r.appliedBy;
    if (r.bandwidthKbps > 0) meta["bandwidth_kbps"] = QString::number(r.bandwidthKbps);
    if (r.expiresAt.isValid()) meta["expires_at"] = r.expiresAt.toString(Qt::ISODate);
    QString sev = (r.state == DeviceState::ISOLATED) ? "HIGH" : "MEDIUM";
    m_timeline->recordEvent("DeviceController", action, sev,
        r.ip, r.hostname.isEmpty() ? r.ip : r.hostname,
        QString("Device %1 [%2]: %3").arg(r.ip, stateToString(r.state), r.reason),
        meta);
}


DeviceState DeviceController::stateOf(const QString& ip) const
{
    QMutexLocker lk(&m_mutex);
    return m_records.value(ip).state;
}

DeviceControlRecord DeviceController::record(const QString& ip) const
{
    QMutexLocker lk(&m_mutex);
    return m_records.value(ip);
}

QList<DeviceControlRecord> DeviceController::allRecords() const
{
    QMutexLocker lk(&m_mutex);
    return m_records.values();
}

QList<DeviceControlRecord> DeviceController::activeQuarantines() const
{
    QMutexLocker lk(&m_mutex);
    QList<DeviceControlRecord> out;
    for (const auto& r : m_records) {
        if (r.state == DeviceState::QUARANTINED || r.state == DeviceState::ISOLATED ||
            r.state == DeviceState::THROTTLED) {
            out.append(r);
        }
    }
    return out;
}


QVariantMap DeviceController::stats() const
{
    QMutexLocker lk(&m_mutex);
    QVariantMap m;
    m["quarantine_count"]      = (qulonglong)m_quarantineCount;
    m["isolated_count"]        = (qulonglong)m_isolatedCount;
    m["throttle_count"]        = (qulonglong)m_throttleCount;
    m["restore_count"]         = (qulonglong)m_restoreCount;
    m["expiries_processed"]    = (qulonglong)m_expiriesProcessed;
    m["remote_actions"]        = (qulonglong)m_remoteActions;
    m["active_records"]        = m_records.size();
    int q = 0, i = 0, t = 0, n = 0, inv = 0;
    for (const auto& r : m_records) {
        if (r.state == DeviceState::QUARANTINED)        q++;
        else if (r.state == DeviceState::ISOLATED)      i++;
        else if (r.state == DeviceState::THROTTLED)     t++;
        else if (r.state == DeviceState::INVESTIGATING) inv++;
        else                                              n++;
    }
    m["currently_quarantined"] = q;
    m["currently_isolated"]    = i;
    m["currently_throttled"]   = t;
    m["currently_investigating"] = inv;
    m["currently_normal"]      = n;
    m["nft_table_ready"]       = m_nftTableReady;
    m["state_path"]            = m_statePath;
    m["lan_cidr"]              = m_lanCIDR;
    m["ssh_key_configured"]    = QFile::exists(m_sshKeyPath);
    return m;
}
