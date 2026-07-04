// ============================================================================
//  SentinelFirewall
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
//
//  ReconDetectionEngine implementation — see header for the model.
// ============================================================================
#include "ReconDetectionEngine.h"
#include <algorithm>

// ── Offensive-tooling fingerprints (User-Agent / client substrings) ─────────
// Strong, low-false-positive markers of automated offensive tooling. Generic
// libraries (curl/python-requests) are deliberately NOT here — the velocity
// multiplier catches scripted abuse without flagging legitimate automation.
static const char* kScannerTools[] = {
    "nmap", "masscan", "zmap", "zgrab", "nikto", "sqlmap", "gobuster", "dirb",
    "dirbuster", "feroxbuster", "ffuf", "wfuzz", "wpscan", "joomscan", "nuclei",
    "openvas", "nessus", "acunetix", "qualys", "hydra", "medusa", "metasploit",
    "whatweb", "arachni", "skipfish", "commix", "xsser",
    "dirsearch", "katana", "httpx", "sn1per", "rustscan", "naabu",   // "httpx" not "httpx " (was unmatchable); de-duped
    nullptr
};

// ── Vulnerability-probe path/payload markers (T1595.002) ───────────────────
static const char* kVulnProbes[] = {
    "/.env", "/.git", "/.aws", "/.ssh", "/.svn", "/wp-login", "/wp-admin",
    "/xmlrpc.php", "/phpmyadmin", "/pma", "/administrator", "/actuator",
    "/server-status", "/config.php", "/vendor/phpunit", "/jolokia", "/solr/",
    "/struts", "/cgi-bin/", "/manager/html", "/etc/passwd", "../", "..%2f",
    "${jndi:", "/api/jsonrpc", "/owa/", "/autodiscover", "/boaform", "/jenkins",
    "/hudson", "/.well-known/security", "' or '1'='1", "union select",
    "union+select", "/wp-content/plugins", ".action", "/_ignition", "/druid/",
    "/geoserver", "/api/v2/cmdb", "<script>", "/wp-json/wp/v2/users",
    nullptr
};

// Service ports attackers most commonly target during discovery.
static bool portIsSensitive(quint16 p) {
    switch (p) {
        case 21: case 22: case 23: case 25: case 53: case 110: case 135:
        case 139: case 143: case 389: case 445: case 636: case 1433: case 1521:
        case 2049: case 3306: case 3389: case 5432: case 5900: case 5985:
        case 5986: case 6379: case 8080: case 8443: case 9200: case 11211:
        case 27017:
            return true;
        default: return false;
    }
}

ReconDetectionEngine::ReconDetectionEngine(QObject* parent) : QObject(parent) {
    m_decayTimer = new QTimer(this);
    connect(m_decayTimer, &QTimer::timeout, this, &ReconDetectionEngine::decayCycle);
}

ReconDetectionEngine::~ReconDetectionEngine() { stop(); }

void ReconDetectionEngine::start() {
    if (m_running) return;
    m_running = true;
    m_decayTimer->start(30 * 1000);   // age out / re-evaluate every 30s
    emit logMessage("INFO",
        QString("[Recon] Started — early-warning recon detection active "
                "(observe=%1 confirm=%2 imminent=%3)")
            .arg(m_observeThreshold, 0, 'f', 2)
            .arg(m_confirmThreshold, 0, 'f', 2)
            .arg(m_imminentThreshold, 0, 'f', 2));
}

void ReconDetectionEngine::stop() {
    if (!m_running) return;
    m_running = false;
    if (m_decayTimer) m_decayTimer->stop();
}

void ReconDetectionEngine::setThresholds(double observe, double confirm, double imminent) {
    QMutexLocker lk(&m_mutex);
    m_observeThreshold  = qBound(0.05, observe,  0.95);
    m_confirmThreshold  = qBound(m_observeThreshold + 0.01, confirm,  0.98);
    m_imminentThreshold = qBound(m_confirmThreshold + 0.01, imminent, 0.99);
}

// ── static helpers ──────────────────────────────────────────────────────────
bool ReconDetectionEngine::isScannerUserAgent(const QString& ua, QString* toolOut) {
    if (ua.isEmpty()) return false;
    const QString l = ua.toLower();
    for (int i = 0; kScannerTools[i]; ++i) {
        if (l.contains(QLatin1String(kScannerTools[i]))) {
            if (toolOut) *toolOut = QString::fromLatin1(kScannerTools[i]).trimmed();
            return true;
        }
    }
    return false;
}

bool ReconDetectionEngine::isVulnProbePath(const QString& path, QString* whatOut) {
    if (path.isEmpty()) return false;
    const QString l = path.toLower();
    for (int i = 0; kVulnProbes[i]; ++i) {
        if (l.contains(QLatin1String(kVulnProbes[i]))) {
            if (whatOut) *whatOut = QString::fromLatin1(kVulnProbes[i]);
            return true;
        }
    }
    return false;
}

bool ReconDetectionEngine::isStealthScanFlags(const QString& flags) {
    if (flags.isEmpty()) return true;                       // NULL scan
    const QString f = flags.toUpper();
    if (f == "F" || f == "FIN") return true;                // FIN scan
    if (f.contains('F') && f.contains('P') && f.contains('U')) return true; // Xmas
    return false;
}

bool ReconDetectionEngine::isSensitivePort(quint16 port) { return portIsSensitive(port); }

// ── core scoring ─────────────────────────────────────────────────────────────
ReconProfile& ReconDetectionEngine::profileRef(const QString& srcIP) {
    auto it = m_profiles.find(srcIP);
    if (it == m_profiles.end()) {
        // DoS GUARD: srcIP is attacker-spoofable; without a cap a spoofed-source
        // flood (trivial with IPv6 — 2^64 addrs/subnet) mints unbounded
        // ReconProfile objects and OOM-kills the firewall. When full, evict the
        // stalest profile before inserting so the map stays bounded.
        static const int kMaxProfiles = 100000;
        if (m_profiles.size() >= kMaxProfiles) {
            QString stalest; qint64 oldest = -1;
            for (auto i = m_profiles.constBegin(); i != m_profiles.constEnd(); ++i) {
                qint64 ls = i.value().lastSeenMs ? i.value().lastSeenMs : i.value().firstSeenMs;
                if (oldest < 0 || ls < oldest) { oldest = ls; stalest = i.key(); }
            }
            if (!stalest.isEmpty()) m_profiles.remove(stalest);
        }
        ReconProfile p;
        p.srcIP = srcIP;
        p.firstSeenMs = QDateTime::currentMSecsSinceEpoch();
        it = m_profiles.insert(srcIP, p);
    }
    return it.value();
}

void ReconDetectionEngine::recompute(ReconProfile& p) {
    const double portBreadth = qMin(double(p.portsHit.size()) / 20.0, 1.0);
    const double vuln        = qMin(double(p.vulnProbeHits)    / 5.0,  1.0);
    const double scannerFp   = qMin(double(p.scannerFpHits)    / 2.0,  1.0);
    const double enumr       = qMin(double(p.enumHits)         / 10.0, 1.0);
    const double host        = qMin(double(p.hostDiscoveryHits)/ 10.0, 1.0);
    const double brute       = qMin(double(p.authFailures)     / 8.0,  1.0);

    // Weighted blend (maxes sum > 1 on purpose; a single strong signal alone
    // should not max out, but two or three combined push toward imminent).
    double raw = 0.32 * scannerFp
               + 0.30 * vuln
               + 0.28 * portBreadth
               + 0.12 * enumr
               + 0.10 * host
               + 0.16 * brute;

    // Velocity multiplier: a fast burst is far more attack-like than the same
    // count spread over hours.
    const double spanSec = qMax(1.0, double(p.lastSeenMs - p.firstSeenMs) / 1000.0);
    const double rate    = double(p.totalEvents) / spanSec;     // events/sec
    const double velocity = 1.0 + qMin(rate / 5.0, 0.4);        // up to +40%

    p.imminence = qBound(0.0, raw * velocity, 1.0);

    // HARD-TRIGGER floors (fail-open fix): the weighted blend alone caps a PURE
    // port sweep at ~0.39 and a PURE brute-force at ~0.22, so neither could EVER
    // reach RECON_CONFIRMED (0.60) — the two most common recon/brute patterns
    // silently failed open. A single unambiguous strong signal must be able to
    // confirm on its own, independent of the blend.
    double floorImm = 0.0;
    if (p.portsHit.size() >= 20)  floorImm = qMax(floorImm, m_confirmThreshold);   // wide port sweep
    if (p.portsHit.size() >= 50)  floorImm = qMax(floorImm, m_imminentThreshold);  // aggressive scan
    if (p.authFailures    >= 15)  floorImm = qMax(floorImm, m_confirmThreshold);   // brute / password-spray
    if (p.vulnProbeHits   >= 5)   floorImm = qMax(floorImm, m_confirmThreshold);   // active vuln scanning
    if (floorImm > p.imminence)   p.imminence = floorImm;

    if      (p.imminence >= m_imminentThreshold) p.tier = "ATTACK_IMMINENT";
    else if (p.imminence >= m_confirmThreshold)  p.tier = "RECON_CONFIRMED";
    else if (p.imminence >= m_observeThreshold)  p.tier = "OBSERVING";
    else                                         p.tier = "IDLE";
}

bool ReconDetectionEngine::elevateLocked(ReconProfile& p, QVariantMap& detailOut,
                                         QString& tierOut, double& immOut,
                                         bool& imminentOut) {
    recompute(p);
    bool fire = false;
    imminentOut = false;
    if (p.imminence >= m_imminentThreshold && !p.alertedImminent) {
        p.alertedImminent = true; p.alertedConfirmed = true;
        fire = true; imminentOut = true;
    } else if (p.imminence >= m_confirmThreshold && !p.alertedConfirmed) {
        p.alertedConfirmed = true;
        fire = true;
    }
    if (fire) {
        detailOut = profileToMap(p);
        tierOut   = p.tier;
        immOut    = p.imminence;
        m_recentAlerts.prepend(detailOut);
        while (m_recentAlerts.size() > MAX_ALERTS) m_recentAlerts.removeLast();
        m_totalAlerts++;
        if (imminentOut) m_totalImminent++;
    }
    return fire;
}

void ReconDetectionEngine::emitElevation(const QString& srcIP, double imm,
                                         const QString& tier,
                                         const QVariantMap& detail, bool imminent) {
    emit reconAlert(srcIP, imm, tier, detail);
    emit logMessage(imminent ? "CRIT" : "WARN",
        QString("[Recon] %1 — source=%2 imminence=%3 techniques=[%4]")
            .arg(tier, srcIP)
            .arg(imm, 0, 'f', 2)
            .arg(detail.value("techniques").toStringList().join(',')));
    if (imminent) emit attackImminent(srcIP, detail);
}

// ── ingestion ────────────────────────────────────────────────────────────────
void ReconDetectionEngine::observeConnection(const QString& srcIP, quint16 dstPort,
                                             const QString& tcpFlags) {
    if (!m_running || srcIP.isEmpty()) return;
    QVariantMap detail; QString tier; double imm = 0; bool imminent = false; bool fire = false;
    {
        QMutexLocker lk(&m_mutex);
        ReconProfile& p = profileRef(srcIP);
        p.lastSeenMs = QDateTime::currentMSecsSinceEpoch();
        p.totalEvents++; m_totalEvents++;
        p.synProbes++;
        p.portsHit.insert(dstPort);
        p.techniques.insert("T1595.001");                       // Active Scanning: Scanning IP Blocks
        if (p.portsHit.size() >= 5) p.techniques.insert("T1046"); // Network Service Discovery
        if (isStealthScanFlags(tcpFlags)) {
            p.scannerFpHits++;
            p.techniques.insert("T1595.001");
            if (p.notableProbes.size() < 24)
                p.notableProbes << QString("stealth-scan flags='%1' port=%2").arg(tcpFlags).arg(dstPort);
        }
        if (isSensitivePort(dstPort) && p.notableProbes.size() < 24)
            p.notableProbes << QString("probe sensitive port %1").arg(dstPort);
        fire = elevateLocked(p, detail, tier, imm, imminent);
    }
    if (fire) emitElevation(srcIP, imm, tier, detail, imminent);
}

void ReconDetectionEngine::observeHttp(const QString& srcIP, const QString& method,
                                       const QString& path, const QString& userAgent) {
    if (!m_running || srcIP.isEmpty()) return;
    QVariantMap detail; QString tier; double imm = 0; bool imminent = false; bool fire = false;
    {
        QMutexLocker lk(&m_mutex);
        ReconProfile& p = profileRef(srcIP);
        p.lastSeenMs = QDateTime::currentMSecsSinceEpoch();
        p.totalEvents++; m_totalEvents++;

        QString tool;
        if (isScannerUserAgent(userAgent, &tool)) {
            p.scannerFpHits++;
            p.techniques.insert("T1595.002");                   // Active Scanning: Vulnerability Scanning
            if (p.notableProbes.size() < 24)
                p.notableProbes << QString("scanner UA: %1").arg(tool);
        }
        // BEHAVIORAL (UA-independent) scan detection: a self-identifying UA is
        // trivially spoofed/blanked, so don't rely on it alone. Track distinct
        // paths (capped) — many distinct paths from one source is directory/endpoint
        // enumeration regardless of UA — and treat a blank UA as a mild signal.
        if (!path.isEmpty() && p.distinctPaths.size() < 512)
            p.distinctPaths.insert(path.left(256));
        if (!p.enumCounted && p.distinctPaths.size() >= 15) {
            p.enumCounted = true;
            p.enumHits += 3;                                    // strong enumeration behavior
            p.techniques.insert("T1595.003");                  // Active Scanning: Wordlist Scanning
            if (p.notableProbes.size() < 24)
                p.notableProbes << QString("path enumeration: %1 distinct paths").arg(p.distinctPaths.size());
        }
        if (userAgent.trimmed().isEmpty()) p.enumHits++;       // missing UA — mild automation signal
        QString what;
        if (isVulnProbePath(path, &what)) {
            p.vulnProbeHits++;
            p.techniques.insert("T1595.002");
            if (p.notableProbes.size() < 24)
                p.notableProbes << QString("%1 %2").arg(method, what);
        } else {
            // Enumeration: HEAD/OPTIONS sweeps or many distinct paths = casing.
            const QString m = method.toUpper();
            if (m == "HEAD" || m == "OPTIONS") {
                p.enumHits++;
                p.techniques.insert("T1592");                    // Gather Victim Host Information
            }
        }
        fire = elevateLocked(p, detail, tier, imm, imminent);
    }
    if (fire) emitElevation(srcIP, imm, tier, detail, imminent);
}

void ReconDetectionEngine::observeHostDiscovery(const QString& srcIP) {
    if (!m_running || srcIP.isEmpty()) return;
    QVariantMap detail; QString tier; double imm = 0; bool imminent = false; bool fire = false;
    {
        QMutexLocker lk(&m_mutex);
        ReconProfile& p = profileRef(srcIP);
        p.lastSeenMs = QDateTime::currentMSecsSinceEpoch();
        p.totalEvents++; m_totalEvents++;
        p.hostDiscoveryHits++;
        p.techniques.insert("T1018");                            // Remote System Discovery
        fire = elevateLocked(p, detail, tier, imm, imminent);
    }
    if (fire) emitElevation(srcIP, imm, tier, detail, imminent);
}

void ReconDetectionEngine::observeAuthAttempt(const QString& srcIP, bool failed,
                                              const QString& user) {
    if (!m_running || srcIP.isEmpty()) return;
    QVariantMap detail; QString tier; double imm = 0; bool imminent = false; bool fire = false;
    {
        QMutexLocker lk(&m_mutex);
        ReconProfile& p = profileRef(srcIP);
        p.lastSeenMs = QDateTime::currentMSecsSinceEpoch();
        p.totalEvents++; m_totalEvents++;
        if (failed) {
            p.authFailures++;
            p.techniques.insert("T1110");                        // Brute Force
            if (!user.isEmpty()) p.techniques.insert("T1589");   // Gather Victim Identity Info
        }
        fire = elevateLocked(p, detail, tier, imm, imminent);
    }
    if (fire) emitElevation(srcIP, imm, tier, detail, imminent);
}

void ReconDetectionEngine::observeIDSAlert(const QString& srcIP, const QVariantMap& alert) {
    if (!m_running || srcIP.isEmpty()) return;
    QVariantMap detail; QString tier; double imm = 0; bool imminent = false; bool fire = false;
    {
        QMutexLocker lk(&m_mutex);
        ReconProfile& p = profileRef(srcIP);
        p.lastSeenMs = QDateTime::currentMSecsSinceEpoch();
        p.totalEvents++; m_totalEvents++;

        const QString sig = (alert.value("signature").toString() + " " +
                             alert.value("category").toString() + " " +
                             alert.value("description").toString()).toLower();
        if (sig.contains("scan") || sig.contains("t1046") || sig.contains("recon") ||
            sig.contains("sweep") || sig.contains("enumeration") || sig.contains("probe")) {
            p.scannerFpHits++;
            p.techniques.insert("T1595.001");
            if (p.notableProbes.size() < 24)
                p.notableProbes << QString("IDS: %1").arg(alert.value("signature").toString());
        }
        if (sig.contains("brute") || sig.contains("login")) {
            p.authFailures++;
            p.techniques.insert("T1110");
        }
        if (sig.contains("sql") || sig.contains("xss") || sig.contains("traversal") ||
            sig.contains("rce") || sig.contains("exploit") || sig.contains("cve")) {
            p.vulnProbeHits++;
            p.techniques.insert("T1595.002");
        }
        fire = elevateLocked(p, detail, tier, imm, imminent);
    }
    if (fire) emitElevation(srcIP, imm, tier, detail, imminent);
}

// ── decay / aging ────────────────────────────────────────────────────────────
void ReconDetectionEngine::decayCycle() {
    QMutexLocker lk(&m_mutex);
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    for (auto it = m_profiles.begin(); it != m_profiles.end(); ) {
        ReconProfile& p = it.value();
        if (now - p.lastSeenMs > qint64(m_staleSec) * 1000) {
            it = m_profiles.erase(it);                           // forget idle sources
            continue;
        }
        recompute(p);
        // Hysteresis: once a source falls back to idle, allow it to re-alert if a
        // fresh campaign spikes it again.
        if (p.imminence < m_observeThreshold) {
            p.alertedConfirmed = false;
            p.alertedImminent  = false;
        }
        ++it;
    }
}

// ── query ────────────────────────────────────────────────────────────────────
QVariantMap ReconDetectionEngine::profileToMap(const ReconProfile& p) const {
    QStringList techs;
    for (const auto& t : p.techniques) techs << t;
    techs.sort();
    QVariantMap m;
    m["src_ip"]              = p.srcIP;
    m["first_seen"]         = QDateTime::fromMSecsSinceEpoch(p.firstSeenMs).toUTC().toString(Qt::ISODate);
    m["last_seen"]          = QDateTime::fromMSecsSinceEpoch(p.lastSeenMs).toUTC().toString(Qt::ISODate);
    m["distinct_ports"]     = p.portsHit.size();
    m["syn_probes"]         = p.synProbes;
    m["vuln_probe_hits"]    = p.vulnProbeHits;
    m["scanner_fp_hits"]    = p.scannerFpHits;
    m["enum_hits"]          = p.enumHits;
    m["host_discovery_hits"]= p.hostDiscoveryHits;
    m["auth_failures"]      = p.authFailures;
    m["total_events"]       = p.totalEvents;
    m["techniques"]         = techs;
    m["notable_probes"]     = p.notableProbes;
    m["imminence"]          = p.imminence;
    m["tier"]               = p.tier;
    return m;
}

QVariantList ReconDetectionEngine::activeProfiles() const {
    QMutexLocker lk(&m_mutex);
    QList<ReconProfile> ps = m_profiles.values();
    std::sort(ps.begin(), ps.end(), [](const ReconProfile& a, const ReconProfile& b) {
        return a.imminence > b.imminence;     // most-threatening first
    });
    QVariantList out;
    for (const auto& p : ps) out << profileToMap(p);
    return out;
}

QVariantList ReconDetectionEngine::recentAlerts(int max) const {
    QMutexLocker lk(&m_mutex);
    QVariantList out;
    for (int i = 0; i < m_recentAlerts.size() && i < max; ++i) out << m_recentAlerts.at(i);
    return out;
}

QVariantMap ReconDetectionEngine::statistics() const {
    QMutexLocker lk(&m_mutex);
    QVariantMap m;
    m["running"]          = m_running;
    m["tracked_sources"]  = m_profiles.size();
    m["total_events"]     = (qulonglong)m_totalEvents;
    m["total_alerts"]     = (qulonglong)m_totalAlerts;
    m["attack_imminent"]  = (qulonglong)m_totalImminent;
    m["observe_threshold"]  = m_observeThreshold;
    m["confirm_threshold"]  = m_confirmThreshold;
    m["imminent_threshold"] = m_imminentThreshold;
    return m;
}

double ReconDetectionEngine::imminenceFor(const QString& ip) const {
    QMutexLocker lk(&m_mutex);
    auto it = m_profiles.constFind(ip);
    return it == m_profiles.constEnd() ? 0.0 : it.value().imminence;
}

QVariantMap ReconDetectionEngine::profileFor(const QString& ip) const {
    QMutexLocker lk(&m_mutex);
    auto it = m_profiles.constFind(ip);
    return it == m_profiles.constEnd() ? QVariantMap() : profileToMap(it.value());
}

void ReconDetectionEngine::clearProfile(const QString& ip) {
    QMutexLocker lk(&m_mutex);
    m_profiles.remove(ip);
}
