// ============================================================================
//  SentinelFirewall
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
//
//  DeviceMonitor implementation — see header for the model.
// ============================================================================
#include "DeviceMonitor.h"
#include <algorithm>

DeviceMonitor::DeviceMonitor(QObject* parent) : QObject(parent) {
    m_pruneTimer = new QTimer(this);
    connect(m_pruneTimer, &QTimer::timeout, this, &DeviceMonitor::pruneCycle);
}
DeviceMonitor::~DeviceMonitor() { stop(); }

void DeviceMonitor::start() {
    if (m_running) return;
    m_running = true;
    m_pruneTimer->start(60 * 1000);
    emit logMessage("INFO", "[DeviceMonitor] Started — per-device endpoint monitoring active");
}
void DeviceMonitor::stop() {
    if (!m_running) return;
    m_running = false;
    if (m_pruneTimer) m_pruneTimer->stop();
}

void DeviceMonitor::setConnectionAllowlist(const QStringList& entries) {
    QMutexLocker lk(&m_mutex);
    m_allowlist = entries;
}

bool DeviceMonitor::isPrivateIP(const QString& ip) {
    if (ip.isEmpty()) return true;                       // unknown → don't flag
    if (ip == "::1" || ip.startsWith("127.")) return true;
    if (ip.startsWith("10.") || ip.startsWith("192.168.")) return true;
    if (ip.startsWith("169.254.") || ip.startsWith("fe80")) return true;  // link-local
    if (ip.startsWith("fc") || ip.startsWith("fd")) return true;          // ULA IPv6
    if (ip.startsWith("172.")) {                          // 172.16.0.0 – 172.31.255.255
        const int second = ip.section('.', 1, 1).toInt();
        if (second >= 16 && second <= 31) return true;
    }
    return false;
}

bool DeviceMonitor::isAllowedDestination(const QString& ip) const {
    if (isPrivateIP(ip)) return true;                    // intra-LAN/loopback is fine
    for (const QString& a : m_allowlist) {
        if (a.isEmpty()) continue;
        if (ip == a) return true;
        // CIDR/prefix: "203.0.113." matches 203.0.113.x
        if (a.endsWith(".") && ip.startsWith(a)) return true;
        if (a.contains('/')) {                            // crude CIDR: match network prefix octets
            const QString net = a.section('/', 0, 0);
            const QString pfx = net.section('.', 0, 2) + ".";
            if (ip.startsWith(pfx)) return true;
        }
        // Domain allowlist entry: require a real label/suffix match, NOT a raw
        // substring — `ip.contains(a)` was a fail-open (C2 at 188.8.8.83 matched an
        // allowlisted "8.8.8.8"), silently authorizing any destination embedding it.
        if (!a.front().isDigit() && (ip == a || ip.endsWith("." + a))) return true;
    }
    return false;
}

DeviceRecord& DeviceMonitor::deviceRef(const QString& ip) {
    auto it = m_devices.find(ip);
    if (it == m_devices.end()) {
        // DoS GUARD: the telemetry path keys records on a caller-supplied (spoofable)
        // ip, so a flood of distinct ips would mint unbounded DeviceRecords (OOM).
        // When full, evict the stalest before inserting.
        static const int kMaxDevices = 100000;
        if (m_devices.size() >= kMaxDevices) {
            QString stalest; qint64 oldest = -1;
            for (auto i = m_devices.constBegin(); i != m_devices.constEnd(); ++i) {
                qint64 ls = i.value().lastSeenMs ? i.value().lastSeenMs : i.value().firstSeenMs;
                if (oldest < 0 || ls < oldest) { oldest = ls; stalest = i.key(); }
            }
            if (!stalest.isEmpty()) m_devices.remove(stalest);
        }
        DeviceRecord d;
        d.ip = ip;
        d.firstSeenMs = QDateTime::currentMSecsSinceEpoch();
        it = m_devices.insert(ip, d);
    }
    return it.value();
}

void DeviceMonitor::evaluate(DeviceRecord& d) {
    QStringList anomalies;
    int unauthorized = 0;

    // 1. Connections to non-allowlisted destinations — ONLY in strict mode, i.e.
    //    when an explicit allowlist is configured (e.g. for a locked-down server,
    //    kiosk, or OT device). Without an allowlist we do NOT flag external
    //    connections by destination, or every device browsing the web would
    //    false-positive. RFC1918/loopback are always allowed regardless.
    if (!m_allowlist.isEmpty()) {
        for (const QString& c : d.connections) {
            const QString ipPart = c.section(':', 0, 0).trimmed();   // "remoteIP:port (proc)"
            if (!isAllowedDestination(ipPart)) {
                unauthorized++;
                if (anomalies.size() < 40)
                    anomalies << ("unauthorized connection → " + c);
            }
        }
    }

    // 2. Processes the host agent flagged as abnormal.
    for (const DeviceProcess& p : d.processes) {
        if (p.flaggedByAgent) {
            anomalies << QString("abnormal app: %1 (pid %2)%3")
                .arg(p.name).arg(p.pid)
                .arg(p.agentNote.isEmpty() ? QString() : " — " + p.agentNote);
        }
    }

    // 3. Exfil-sized uploads.
    if (m_exfilBytes > 0 && d.bytesUp > m_exfilBytes) {
        anomalies << QString("possible data exfiltration — %1 MB uploaded")
            .arg(d.bytesUp / (1024 * 1024));
    }

    // 4. Cookie / credential-store uploads reported by the agent.
    for (const QString& u : d.uploads) {
        const QString lu = u.toLower();
        if (lu.contains("cookie") || lu.contains("login data") || lu.contains("credential") ||
            lu.contains("wallet") || lu.contains(".kdbx") || lu.contains("id_rsa")) {
            anomalies << ("sensitive data uploaded: " + u);
        }
    }

    d.anomalies = anomalies;

    // Risk blend (capped). Unauthorized connections + flagged apps dominate.
    double risk = 0.0;
    risk += qMin(unauthorized * 0.25, 0.6);
    int flagged = 0; for (const DeviceProcess& p : d.processes) if (p.flaggedByAgent) flagged++;
    risk += qMin(flagged * 0.30, 0.6);
    if (m_exfilBytes > 0 && d.bytesUp > m_exfilBytes) risk += 0.4;
    if (!d.anomalies.isEmpty() &&
        (d.anomalies.join(' ').contains("sensitive data uploaded"))) risk += 0.3;
    d.riskScore = qBound(0.0, risk, 1.0);
}

QVariantMap DeviceMonitor::toMap(const DeviceRecord& d) const {
    QVariantMap m;
    m["ip"]            = d.ip;
    m["mac"]           = d.mac;
    m["hostname"]      = d.hostname;
    m["os"]            = d.os;
    m["agent_version"] = d.agentVersion;
    m["has_agent"]     = !d.agentVersion.isEmpty();
    m["first_seen"]    = QDateTime::fromMSecsSinceEpoch(d.firstSeenMs).toUTC().toString(Qt::ISODate);
    m["last_seen"]     = QDateTime::fromMSecsSinceEpoch(d.lastSeenMs).toUTC().toString(Qt::ISODate);
    m["process_count"] = d.processes.size();
    m["connection_count"] = d.connections.size();
    m["connections"]   = QVariant(d.connections);
    m["downloads"]     = QVariant(d.downloads);
    m["uploads"]       = QVariant(d.uploads);
    m["bytes_up"]      = (qulonglong)d.bytesUp;
    m["bytes_down"]    = (qulonglong)d.bytesDown;
    m["anomalies"]     = QVariant(d.anomalies);
    m["risk"]          = d.riskScore;
    m["isolated"]      = d.isolated;
    m["monitored"]     = d.monitored;
    QVariantList procs;
    for (const DeviceProcess& p : d.processes) {
        QVariantMap pm;
        pm["pid"]   = p.pid;
        pm["name"]  = p.name;
        pm["exe"]   = p.exePath;
        pm["sha256"]= p.sha256;
        pm["user"]  = p.user;
        pm["connections"]     = p.connectionCount;
        pm["remote_endpoints"]= QVariant(p.remoteEndpoints);
        pm["flagged"]         = p.flaggedByAgent;
        pm["note"]            = p.agentNote;
        procs << pm;
    }
    m["processes"] = procs;
    return m;
}

void DeviceMonitor::ingestTelemetry(const QString& ip, const QVariantMap& t) {
    if (!m_running || ip.isEmpty()) return;
    bool fireDangerous = false, fireAnomaly = false;
    double risk = 0.0; QStringList anoms; QVariantMap detail;
    {
        QMutexLocker lk(&m_mutex);
        DeviceRecord& d = deviceRef(ip);
        d.lastSeenMs = QDateTime::currentMSecsSinceEpoch();
        m_totalTelemetry++;

        if (t.contains("hostname"))      d.hostname     = t.value("hostname").toString();
        if (t.contains("mac"))           d.mac          = t.value("mac").toString();
        if (t.contains("os"))            d.os           = t.value("os").toString();
        if (t.contains("agent_version")) d.agentVersion = t.value("agent_version").toString();
        if (t.contains("bytes_up"))      d.bytesUp      = t.value("bytes_up").toLongLong();
        if (t.contains("bytes_down"))    d.bytesDown    = t.value("bytes_down").toLongLong();
        if (t.contains("downloads"))     d.downloads    = t.value("downloads").toStringList();
        if (t.contains("uploads"))       d.uploads      = t.value("uploads").toStringList();

        // DoS guard: a spoofed/compromised agent controls these list lengths. Cap
        // them so one POST can't allocate millions of entries (and stall every
        // other device's ingest while m_mutex is held).
        static const int kMaxItems = 512;

        // Processes
        if (t.contains("processes")) {
            d.processes.clear();
            const QVariantList plist = t.value("processes").toList();
            for (const QVariant& pv : plist) {
                if (d.processes.size() >= kMaxItems) break;
                const QVariantMap pm = pv.toMap();
                DeviceProcess p;
                p.pid             = pm.value("pid").toInt();
                p.name            = pm.value("name").toString();
                p.exePath         = pm.value("exe").toString();
                p.sha256          = pm.value("sha256").toString();
                p.user            = pm.value("user").toString();
                p.connectionCount = pm.value("connections").toInt();
                p.remoteEndpoints = pm.value("remote_endpoints").toStringList();
                p.flaggedByAgent  = pm.value("flagged").toBool();
                p.agentNote       = pm.value("note").toString();
                d.processes.append(p);
            }
        }

        // Connections — accept either ["ip:port (proc)", ...] or structured list
        if (t.contains("connections")) {
            d.connections.clear();
            const QVariant cv = t.value("connections");
            if (cv.typeId() == QMetaType::QStringList || cv.typeId() == QMetaType::QVariantList) {
                for (const QVariant& c : cv.toList()) {
                    if (d.connections.size() >= kMaxItems) break;
                    if (c.typeId() == QMetaType::QVariantMap) {
                        const QVariantMap cm = c.toMap();
                        d.connections << QString("%1:%2 (%3)")
                            .arg(cm.value("remote_ip").toString())
                            .arg(cm.value("remote_port").toInt())
                            .arg(cm.value("proc").toString());
                    } else {
                        d.connections << c.toString();
                    }
                }
            }
        }

        evaluate(d);
        risk = d.riskScore; anoms = d.anomalies;
        const QString sig = anoms.join('|');
        if (sig != d.lastAnomalySig) { d.lastAnomalySig = sig; fireAnomaly = !anoms.isEmpty(); }
        if (risk >= m_dangerThreshold && !d.alertedDangerous) { d.alertedDangerous = true; fireDangerous = true; }
        else if (risk < m_dangerThreshold) d.alertedDangerous = false;
        detail = toMap(d);
        if (fireAnomaly)   m_totalAnomalies++;
        if (fireDangerous) m_totalDangerous++;
    }
    if (fireAnomaly)
        emit deviceAnomaly(ip, risk, anoms, detail);
    if (fireDangerous) {
        emit deviceDangerous(ip, detail);
        emit logMessage("CRIT", QString("[DeviceMonitor] DANGEROUS device %1 (risk %2): %3")
            .arg(ip).arg(risk, 0, 'f', 2).arg(anoms.join("; ")));
    } else if (fireAnomaly) {
        emit logMessage("WARN", QString("[DeviceMonitor] anomaly on %1 (risk %2): %3")
            .arg(ip).arg(risk, 0, 'f', 2).arg(anoms.join("; ")));
    }
}

void DeviceMonitor::observeConnection(const QString& deviceIP, const QString& remoteIP,
                                      int remotePort, const QString& proc) {
    if (!m_running || deviceIP.isEmpty() || remoteIP.isEmpty()) return;
    bool fireDangerous = false, fireAnomaly = false;
    double risk = 0.0; QStringList anoms; QVariantMap detail;
    {
        QMutexLocker lk(&m_mutex);
        DeviceRecord& d = deviceRef(deviceIP);
        d.lastSeenMs = QDateTime::currentMSecsSinceEpoch();
        const QString conn = QString("%1:%2%3").arg(remoteIP).arg(remotePort)
            .arg(proc.isEmpty() ? QString() : " (" + proc + ")");
        if (!d.connections.contains(conn)) {
            d.connections << conn;
            while (d.connections.size() > 200) d.connections.removeFirst();
        }
        evaluate(d);
        risk = d.riskScore; anoms = d.anomalies;
        const QString sig = anoms.join('|');
        if (sig != d.lastAnomalySig) { d.lastAnomalySig = sig; fireAnomaly = !anoms.isEmpty(); }
        if (risk >= m_dangerThreshold && !d.alertedDangerous) { d.alertedDangerous = true; fireDangerous = true; }
        else if (risk < m_dangerThreshold) d.alertedDangerous = false;
        detail = toMap(d);
        if (fireAnomaly)   m_totalAnomalies++;
        if (fireDangerous) m_totalDangerous++;
    }
    if (fireAnomaly)   emit deviceAnomaly(deviceIP, risk, anoms, detail);
    if (fireDangerous) emit deviceDangerous(deviceIP, detail);
}

void DeviceMonitor::markIsolated(const QString& ip, bool isolated) {
    QMutexLocker lk(&m_mutex);
    auto it = m_devices.find(ip);
    if (it != m_devices.end()) it.value().isolated = isolated;
}

void DeviceMonitor::queueAgentCommand(const QString& ip, const QVariantMap& cmd) {
    if (ip.isEmpty()) return;
    QMutexLocker lk(&m_mutex);
    QVariantList& q = m_agentCommands[ip];
    // Bound the queue so a perpetually-offline agent can't make us grow forever,
    // and de-dup identical pending commands (e.g. repeated kills of the same pid).
    for (const QVariant& v : q) if (v.toMap() == cmd) return;
    if (q.size() >= 64) q.removeFirst();
    q.append(cmd);
    ++m_totalCommands;
    emit logMessage("INFO", QString("[DeviceMonitor] queued agent command for %1: %2")
                    .arg(ip, cmd.value("action").toString()));
}

QVariantList DeviceMonitor::takeAgentCommands(const QString& ip) {
    QMutexLocker lk(&m_mutex);
    auto it = m_agentCommands.find(ip);
    if (it == m_agentCommands.end()) return {};
    QVariantList out = it.value();
    it.value().clear();
    return out;
}

int DeviceMonitor::pendingCommandCount() const {
    QMutexLocker lk(&m_mutex);
    int n = 0;
    for (auto it = m_agentCommands.begin(); it != m_agentCommands.end(); ++it) n += it.value().size();
    return n;
}

void DeviceMonitor::pruneCycle() {
    QMutexLocker lk(&m_mutex);
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    for (auto it = m_devices.begin(); it != m_devices.end(); ) {
        if (!it.value().isolated && now - it.value().lastSeenMs > qint64(m_stalePruneSec) * 1000)
            it = m_devices.erase(it);
        else
            ++it;
    }
}

QVariantList DeviceMonitor::devices() const {
    QMutexLocker lk(&m_mutex);
    QList<DeviceRecord> ds = m_devices.values();
    std::sort(ds.begin(), ds.end(), [](const DeviceRecord& a, const DeviceRecord& b) {
        return a.riskScore > b.riskScore;
    });
    QVariantList out;
    for (const auto& d : ds) out << toMap(d);
    return out;
}

QVariantMap DeviceMonitor::deviceDetail(const QString& ip) const {
    QMutexLocker lk(&m_mutex);
    auto it = m_devices.constFind(ip);
    return it == m_devices.constEnd() ? QVariantMap() : toMap(it.value());
}

QVariantMap DeviceMonitor::stats() const {
    QMutexLocker lk(&m_mutex);
    int agented = 0, isolated = 0, atRisk = 0;
    for (const auto& d : m_devices) {
        if (!d.agentVersion.isEmpty()) agented++;
        if (d.isolated) isolated++;
        if (d.riskScore >= m_dangerThreshold) atRisk++;
    }
    QVariantMap m;
    m["running"]          = m_running;
    m["devices"]          = m_devices.size();
    m["agented_devices"]  = agented;
    m["isolated_devices"] = isolated;
    m["at_risk_devices"]  = atRisk;
    m["telemetry_received"] = (qulonglong)m_totalTelemetry;
    m["anomalies"]        = (qulonglong)m_totalAnomalies;
    m["dangerous"]        = (qulonglong)m_totalDangerous;
    m["danger_threshold"] = m_dangerThreshold;
    return m;
}
