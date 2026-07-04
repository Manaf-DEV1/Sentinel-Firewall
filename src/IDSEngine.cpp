// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#include "IDSEngine.h"
#include <QFile>
#include <QDir>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QMutexLocker>
#include <QDateTime>
#include <QTextStream>
#include <QCryptographicHash>
#include <QtMath>
#include <QProcess>

// ── Suricata helpers (recon / scan detection) ───────────────────────────────
// Monitor the configured interface PLUS every other physical, UP interface — so
// a gateway watches BOTH its WAN and its LAN. (A LAN-side scan was previously
// invisible: the IDS only ever watched the single configured interface, which
// defaulted to the WAN.)
static QStringList monitorInterfaces(const QString& primary)
{
    QStringList out;
    if (!primary.isEmpty()) out << primary;
    const auto skip = [](const QString& n) -> bool {
        if (n == "lo") return true;
        static const char* pfx[] = {"docker","veth","br-","virbr","vmnet","vboxnet",
                                    "wg","tun","tap","bond","sentinel","ifb","dummy"};
        for (auto p : pfx) if (n.startsWith(QLatin1String(p))) return true;
        return false;
    };
    QDir dir("/sys/class/net");
    for (const QString& n : dir.entryList(QDir::Dirs | QDir::NoDotAndDotDot)) {
        if (out.contains(n) || skip(n)) continue;
        QFile op("/sys/class/net/" + n + "/operstate");
        if (op.open(QFile::ReadOnly)) {
            const QString st = QString::fromUtf8(op.readAll()).trimmed();
            if (st == "up" || st == "unknown") out << n;   // "unknown" = up for many NICs
        }
    }
    if (out.isEmpty()) out << (primary.isEmpty() ? QStringLiteral("eth0") : primary);
    return out;
}

// Create the dirs Suricata needs and ship a built-in recon/scan ruleset, so the
// IDS -> ReconDetectionEngine chain has signatures even when the ET feed isn't
// present (suricata-update may never have run). $HOME_NET is resolved by Suricata.
static void ensureSuricataAssets()
{
    QDir().mkpath("/etc/suricata/rules");
    QDir().mkpath("/var/log/suricata");
    QDir().mkpath("/run/suricata");
    QFile r("/etc/suricata/rules/sentinel-builtin.rules");
    if (r.open(QFile::WriteOnly | QFile::Truncate)) {
        QTextStream ts(&r);
        ts << "# SentinelFirewall built-in recon/scan IDS rules (auto-generated; do not edit)\n"
           << "alert tcp any any -> $HOME_NET any (msg:\"SENTINEL TCP SYN port scan\"; "
              "flags:S,12; threshold:type threshold, track by_src, count 15, seconds 10; "
              "classtype:attempted-recon; sid:9100001; rev:1;)\n"
           << "alert tcp any any -> $HOME_NET any (msg:\"SENTINEL TCP NULL scan\"; "
              "flags:0; classtype:attempted-recon; sid:9100002; rev:1;)\n"
           << "alert tcp any any -> $HOME_NET any (msg:\"SENTINEL TCP FIN scan\"; "
              "flags:F,12; classtype:attempted-recon; sid:9100003; rev:1;)\n"
           << "alert tcp any any -> $HOME_NET any (msg:\"SENTINEL TCP XMAS scan\"; "
              "flags:FPU,12; classtype:attempted-recon; sid:9100004; rev:1;)\n"
           << "alert icmp any any -> $HOME_NET any (itype:8; threshold:type threshold, "
              "track by_src, count 20, seconds 10; msg:\"SENTINEL ICMP ping sweep\"; "
              "classtype:attempted-recon; sid:9100005; rev:1;)\n";
    }
    // make sure the custom-rules file the config references exists (empty is fine)
    QFile c("/etc/suricata/rules/sentinel-custom.rules");
    if (!c.exists() && c.open(QFile::WriteOnly)) c.close();
}

IDSEngine::IDSEngine(QObject* parent) : QObject(parent)
{
    
    QProcess probe;
    probe.start("suricata", {"--build-info"});
    if (probe.waitForFinished(3000) && probe.exitCode() == 0) {
        m_hasSuricata = true;
        QString out = QString::fromUtf8(probe.readAllStandardOutput());
        for (const QString& line : out.split('\n')) {
            if (line.startsWith("This is Suricata")) {
                m_suricataVersion = line.trimmed();
                break;
            }
        }
    } else if (probe.state() != QProcess::NotRunning) {
        probe.kill();
        probe.waitForFinished(500);
    }

    loadBuiltinSignatures();

    m_eveTailTimer = new QTimer(this);
    connect(m_eveTailTimer, &QTimer::timeout, this, &IDSEngine::tailEveLog);

    m_statsTimer = new QTimer(this);
    connect(m_statsTimer, &QTimer::timeout, this, &IDSEngine::parseSuricataStats);

    m_beaconTimer = new QTimer(this);
    m_beaconTimer->setInterval(60000);
    connect(m_beaconTimer, &QTimer::timeout, this, &IDSEngine::detectBeaconPatterns);
}

IDSEngine::~IDSEngine() { stop(); }

void IDSEngine::loadBuiltinSignatures()
{
    
    addSignature("1001001", "ET MALWARE Cobalt Strike Beacon",
        QByteArray("\x00\x00\xbe\xef", 4), AlertSeverity::CRITICAL,
        "T1219", "C2 communication");

    addSignature("1001002", "ET MALWARE Cobalt Strike HTTPS C2",
        QByteArray("Content-Type: application/octet-stream\r\nX-Malware:"), AlertSeverity::CRITICAL,
        "T1071.001", "C2 over HTTPS");

    addSignature("1001003", "ET MALWARE Mimikatz credential dump",
        QByteArray("sekurlsa"), AlertSeverity::CRITICAL,
        "T1003.001", "LSASS credential dump");

    addSignature("1001004", "ET MALWARE Mimikatz pass-the-hash",
        QByteArray("NTLMv2 Hash"), AlertSeverity::CRITICAL,
        "T1550.002", "Pass-the-hash");

    addSignature("1001005", "ET MALWARE WannaCry ransomware",
        QByteArray("WNcry@2ol7"), AlertSeverity::CRITICAL,
        "T1486", "Ransomware encryption key");

    addSignature("1001006", "ET MALWARE EternalBlue SMB exploit",
        QByteArray("\xff\x53\x4d\x42\x72\x00\x00\x00\x00", 9), AlertSeverity::CRITICAL,
        "T1210", "SMBv1 EternalBlue");

    addSignature("1001007", "ET MALWARE Emotet C2 communication",
        QByteArray("User-Agent: Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 5.1)"),
        AlertSeverity::HIGH, "T1071.001", "Emotet UA");

    addSignature("1001008", "ET C2 SolarWinds SUNBURST beacon",
        QByteArray("avsvmcloud.com"), AlertSeverity::CRITICAL,
        "T1071.004", "SUNBURST C2 domain");

    addSignature("1001009", "ET MALWARE TrickBot C2",
        QByteArray("Content-Type: application/x-www-form-urlencoded\r\n"
                   "User-Agent: WinHTTP loader"), AlertSeverity::CRITICAL,
        "T1071.001", "TrickBot loader");

    addSignature("1001010", "ET MALWARE Sliver C2 beacon",
        QByteArray("\x4b\x57\x41\x4c\x55\x4d\x45", 7), AlertSeverity::CRITICAL,
        "T1219", "Sliver framework");

    addSignature("1002001", "ET EXPLOIT Log4Shell CVE-2021-44228",
        QByteArray("${jndi:"), AlertSeverity::CRITICAL,
        "T1190", "Log4Shell JNDI injection");

    addSignature("1002002", "ET EXPLOIT Log4Shell obfuscated variant",
        QByteArray("${${lower:j}ndi:"), AlertSeverity::CRITICAL,
        "T1190", "Log4Shell obfuscated");

    addSignature("1002003", "ET EXPLOIT Spring4Shell CVE-2022-22965",
        QByteArray("class.module.classLoader"), AlertSeverity::CRITICAL,
        "T1190", "Spring4Shell RCE");

    addSignature("1002004", "ET EXPLOIT ProxyShell CVE-2021-34523",
        QByteArray("autodiscover/autodiscover.json?@"), AlertSeverity::CRITICAL,
        "T1190", "Exchange ProxyShell");

    addSignature("1002005", "ET EXPLOIT ShellShock Bash CVE-2014-6271",
        QByteArray("() { :;}; "), AlertSeverity::CRITICAL,
        "T1059.004", "ShellShock");

    addSignature("1002006", "ET EXPLOIT Heartbleed CVE-2014-0160",
        QByteArray("\x18\x03\x02\x00\x03\x01\x40\x00", 8), AlertSeverity::CRITICAL,
        "T1040", "Heartbleed TLS");

    addSignature("1002007", "ET EXPLOIT PHP RFI attempt",
        QByteArray("php://input"), AlertSeverity::HIGH,
        "T1190", "PHP remote file include");

    addSignature("1002008", "ET EXPLOIT XML External Entity injection",
        QByteArray("<!ENTITY"), AlertSeverity::HIGH,
        "T1190", "XXE injection");

    addSignature("1003001", "ET WEB SQL Injection UNION SELECT",
        QByteArray("UNION SELECT"), AlertSeverity::HIGH,
        "T1190", "SQL injection UNION");

    addSignature("1003002", "ET WEB SQL Injection boolean blind",
        QByteArray("' OR '1'='1"), AlertSeverity::HIGH,
        "T1190", "SQL injection blind");

    addSignature("1003003", "ET WEB SQL Injection time-based",
        QByteArray("SLEEP(5)--"), AlertSeverity::HIGH,
        "T1190", "SQL injection time-based");

    addSignature("1003004", "ET WEB XSS reflected",
        QByteArray("<script>alert"), AlertSeverity::MEDIUM,
        "T1059.007", "XSS reflected");

    addSignature("1003005", "ET WEB XSS DOM-based",
        QByteArray("javascript:eval("), AlertSeverity::MEDIUM,
        "T1059.007", "XSS DOM-based");

    addSignature("1003006", "ET WEB Path traversal attack",
        QByteArray("/../../../etc/passwd"), AlertSeverity::HIGH,
        "T1083", "Directory traversal");

    addSignature("1003007", "ET WEB SSRF internal access",
        QByteArray("169.254.169.254"), AlertSeverity::HIGH,
        "T1552", "SSRF metadata endpoint");

    addSignature("1003008", "ET WEB SSRF kubernetes",
        QByteArray("169.254.169.254/computeMetadata"), AlertSeverity::CRITICAL,
        "T1552.007", "Cloud metadata SSRF");

    addSignature("1003009", "ET WEB Command injection",
        QByteArray(";cat /etc/passwd"), AlertSeverity::CRITICAL,
        "T1059.004", "Command injection");

    addSignature("1003010", "ET WEB OGNL injection",
        QByteArray("%{\"freemarker.template"), AlertSeverity::CRITICAL,
        "T1190", "Template injection");

    addSignature("1004001", "ET SCAN Nmap OS detection",
        QByteArray("masscan"), AlertSeverity::MEDIUM,
        "T1046", "Network scanning");

    addSignature("1004002", "ET SCAN Nmap service detection UA",
        QByteArray("Nmap Scripting Engine"), AlertSeverity::MEDIUM,
        "T1046", "Nmap NSE");

    addSignature("1004003", "ET SCAN Nikto web scanner",
        QByteArray("Nikto/2"), AlertSeverity::MEDIUM,
        "T1595.002", "Nikto web scan");

    addSignature("1004004", "ET SCAN Gobuster directory brute-force",
        QByteArray("gobuster"), AlertSeverity::MEDIUM,
        "T1595.002", "Gobuster scan");

    addSignature("1005001", "ET SHELLCODE NOP sled x86",
        QByteArray(20, '\x90'), AlertSeverity::CRITICAL,
        "T1059", "x86 NOP sled");

    addSignature("1005002", "ET SHELLCODE Metasploit reverse TCP",
        QByteArray("\x6a\x60\x5a\x68", 4), AlertSeverity::CRITICAL,
        "T1059", "Metasploit reverse TCP shell");

    addSignature("1005003", "ET SHELLCODE PowerShell download cradle",
        QByteArray("IEX(New-Object Net.WebClient)"), AlertSeverity::CRITICAL,
        "T1059.001", "PowerShell download cradle");

    addSignature("1005004", "ET SHELLCODE Encoded PowerShell",
        QByteArray("-EncodedCommand"), AlertSeverity::HIGH,
        "T1059.001", "Encoded PowerShell");

    addSignature("1006001", "ET EXFIL DNS TXT record large",
        QByteArray("TXT "), AlertSeverity::MEDIUM,
        "T1048.003", "DNS exfiltration");

    addSignature("1006002", "ET EXFIL Base64 over HTTP POST",
        QByteArray("Content-Type: text/plain\r\n\r\nH4sI"), AlertSeverity::HIGH,
        "T1041", "Base64 exfil HTTP");

    addSignature("1006003", "ET EXFIL Large ICMP tunnelling",
        QByteArray("icmptx"), AlertSeverity::HIGH,
        "T1048.003", "ICMP tunnel");

    emit logMessage("INFO", QString("[IDS] Loaded %1 built-in signatures").arg(m_signatures.size()));
}

void IDSEngine::start(const QString& interface)
{
    if (m_running) return;
    m_running = true;

    if (m_hasSuricata) {
        startSuricata(interface);
        emit logMessage("INFO", QString("[IDS] Suricata %1 started on %2 (mode: %3)")
                        .arg(m_suricataVersion, interface,
                             m_mode == Mode::INLINE_IPS ? "IPS/inline" : "IDS/passive"));
    } else {
        startBuiltinEngine(interface);
        emit logMessage("WARN", "[IDS] Suricata not found — built-in engine active (install suricata for full coverage)");
    }

    m_beaconTimer->start();
}

void IDSEngine::stop()
{
    if (!m_running) return;
    m_running = false;
    m_eveTailTimer->stop();
    m_statsTimer->stop();
    m_beaconTimer->stop();
    if (m_suricataProcess) {
        m_suricataProcess->terminate();
        if (!m_suricataProcess->waitForFinished(5000)) {
            m_suricataProcess->kill();
            m_suricataProcess->waitForFinished(1000);
        }
    }
}

void IDSEngine::startSuricata(const QString& interface)
{
    ensureSuricataAssets();                          // dirs + built-in scan rules
    QString configPath = generateSuricataConfig(interface);

    m_suricataProcess = new QProcess(this);
    QStringList args;
    // --af-packet (no -i) makes Suricata read EVERY interface from the config's
    // af-packet section, so it watches the WAN and the LAN together.
    args << "-c" << configPath << "--af-packet"
         << "--pidfile" << "/run/suricata/suricata.pid";

    connect(m_suricataProcess, &QProcess::readyReadStandardOutput,
            this, &IDSEngine::onSuricataOutput);
    connect(m_suricataProcess, QOverload<int,QProcess::ExitStatus>::of(&QProcess::finished),
            this, [this](int code, QProcess::ExitStatus) {
                emit logMessage("WARN", QString("[IDS] Suricata exited with code %1").arg(code));
            });

    m_suricataProcess->start("suricata", args);
    m_eveTailTimer->start(1000);   
    m_statsTimer->start(10000);    
}

QString IDSEngine::generateSuricataConfig(const QString& interface) const
{
    const QString configPath = "/etc/suricata/sentinel-suricata.yaml";
    const QString homeNet = m_homeNetwork.isEmpty()
        ? "[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]" : m_homeNetwork;
    const QStringList ifaces = monitorInterfaces(interface);   // WAN + LAN + others

    QFile f(configPath);
    if (!f.open(QFile::WriteOnly | QFile::Truncate)) return "/etc/suricata/suricata.yaml";

    QTextStream ts(&f);
    ts << "%YAML 1.1\n---\n"
       << "vars:\n"
       << "  address-groups:\n"
       << "    HOME_NET: \"" << homeNet << "\"\n"
       << "    EXTERNAL_NET: \"!$HOME_NET\"\n\n"
       << "default-log-dir: /var/log/suricata/\n\n"
       << "outputs:\n"
       << "  - eve-log:\n"
       << "      enabled: yes\n"
       << "      filetype: regular\n"
       << "      filename: /var/log/suricata/eve.json\n"
       << "      types:\n"
       << "        - alert\n"
       << "        - anomaly\n"
       << "        - flow\n\n"
       << "af-packet:\n";
    for (int i = 0; i < ifaces.size(); ++i)
        ts << "  - interface: " << ifaces.at(i) << "\n"
           << "    cluster-id: " << (98 + i) << "\n"
           << "    cluster-type: cluster_flow\n"
           << "    use-mmap: yes\n";
    ts << "\n"
       << "default-rule-path: /etc/suricata/rules\n"
       << "rule-files:\n"
       << "  - sentinel-builtin.rules\n"
       << "  - sentinel-custom.rules\n";
    if (QFile::exists("/etc/suricata/rules/emerging-all.rules"))
        ts << "  - emerging-all.rules\n";
    if (QFile::exists("/var/lib/suricata/rules/suricata.rules"))
        ts << "  - /var/lib/suricata/rules/suricata.rules\n";
    // NO set-cpu-affinity / cpu pinning — it fatally fails Suricata on low-core
    // VMs (the old config exited code 1 every boot, so the IDS was silently OFF).
    ts << "\nthreading:\n"
       << "  set-cpu-affinity: no\n"
       << "  detect-thread-ratio: 1.0\n";
    return configPath;
}

void IDSEngine::tailEveLog()
{
    QFile eve("/var/log/suricata/eve.json");
    if (!eve.open(QFile::ReadOnly)) return;

    // ROTATION/TRUNCATION GUARD (was a silent detection blackout): if eve.json was
    // rotated or truncated (logrotate, disk-full, or attacker-induced), the new
    // file is smaller than our saved offset. seek()ing past EOF then makes atEnd()
    // immediately true, so EVERY subsequent Suricata alert is silently skipped
    // forever. Detect shrinkage and restart from the top.
    if (eve.size() < m_eveFilePos) {
        emit logMessage("WARN", "[IDS] eve.json shrank (rotation/truncation) — resetting tail offset");
        m_eveFilePos = 0;
    }
    eve.seek(m_eveFilePos);

    while (!eve.atEnd()) {
        // Cap per-line read so a single unterminated multi-GB line can't be buffered
        // wholesale into memory (DoS).
        QByteArray line = eve.readLine(1 * 1024 * 1024).trimmed();
        if (line.isEmpty()) continue;
        QJsonDocument doc = QJsonDocument::fromJson(line);
        if (!doc.isObject()) continue;
        QJsonObject obj = doc.object();
        if (obj["event_type"].toString() == "alert")
            processSuricataAlert(obj);
    }
    m_eveFilePos = eve.pos();
}

void IDSEngine::processSuricataAlert(const QJsonObject& alert)
{
    IDSAlert a;
    a.ruleId      = QString::number(alert["alert"]["signature_id"].toInt());
    a.message     = alert["alert"]["signature"].toString();
    a.srcIP       = alert["src_ip"].toString();
    a.dstIP       = alert["dest_ip"].toString();
    a.srcPort     = alert["src_port"].toInt();
    a.dstPort     = alert["dest_port"].toInt();
    a.protocol    = alert["proto"].toString();
    a.timestamp   = QDateTime::fromString(alert["timestamp"].toString(), Qt::ISODate);
    a.category    = alert["alert"]["category"].toString();

    QString sev = alert["alert"]["severity"].toString().toUpper();
    if      (sev == "1" || sev == "CRITICAL") a.severity = AlertSeverity::CRITICAL;
    else if (sev == "2" || sev == "HIGH")     a.severity = AlertSeverity::HIGH;
    else if (sev == "3" || sev == "MEDIUM")   a.severity = AlertSeverity::MEDIUM;
    else                                       a.severity = AlertSeverity::LOW;

    {
        QMutexLocker lk(&m_mutex);
        m_alerts.prepend(a);
        while (m_alerts.size() > MAX_ALERTS) m_alerts.removeLast();
        m_totalAlerts++;
    }
    emit alertGenerated(a);
    if (a.severity == AlertSeverity::CRITICAL)
        emit criticalThreatDetected(a.srcIP, a.message);
}

void IDSEngine::startBuiltinEngine(const QString&)
{
    emit logMessage("INFO", "[IDS] Built-in engine active with " +
                    QString::number(m_signatures.size()) + " signatures");
}

void IDSEngine::inspectPacket(const QString& srcIP, const QString& dstIP,
                               int srcPort, int dstPort, const QString& proto,
                               const QByteArray& payload)
{
    if (!m_running || payload.isEmpty()) return;

    detectPortScan(srcIP, dstPort);

    if (dstPort == 53) detectDNSTunnel(srcIP, payload);

    for (const IDSSignature& sig : m_signatures) {
        if (!sig.pattern.isEmpty() && payload.contains(sig.pattern)) {
            emitAlert(sig, srcIP, dstIP, srcPort, dstPort, proto);
        }
    }

    if (dstPort == 80 || dstPort == 8080 || dstPort == 8443 || dstPort == 443)
        inspectHTTP(srcIP, dstIP, dstPort, payload);

    trackConnection(srcIP, dstIP, dstPort);
}

void IDSEngine::inspectHTTP(const QString& srcIP, const QString& dstIP,
                              int dstPort, const QByteArray& payload)
{
    QString http = QString::fromLatin1(payload).toLower();

    static const QStringList sqliPatterns = {
        "union select", "union+select", "union/**/select", "' or '1'='1",
        "' or 1=1", "admin'--", "' drop table", "1;drop table",
        "sleep(", "benchmark(", "waitfor delay", "pg_sleep(",
        "information_schema", "table_name from", "column_name from",
        "0x", "char(", "ascii(", "substring(", "group_concat("
    };
    for (const QString& p : sqliPatterns) {
        if (http.contains(p)) {
            IDSAlert a;
            a.message  = "SQL Injection: " + p;
            a.srcIP    = srcIP; a.dstIP = dstIP; a.dstPort = dstPort;
            a.severity = AlertSeverity::HIGH;
            a.mitreTechnique = "T1190";
            emitAlertDirect(a);
            break;
        }
    }

    if (http.contains("../") || http.contains("..\\") || http.contains("%2e%2e%2f"))
    {
        IDSAlert a;
        a.message  = "Path traversal attempt";
        a.srcIP    = srcIP; a.dstIP = dstIP; a.dstPort = dstPort;
        a.severity = AlertSeverity::HIGH;
        a.mitreTechnique = "T1083";
        emitAlertDirect(a);
    }

    if (http.contains("169.254.169.254") || http.contains("metadata.google") ||
        http.contains("169.254.170.2")) {
        IDSAlert a;
        a.message  = "SSRF: Cloud metadata endpoint access attempt";
        a.srcIP    = srcIP; a.dstIP = dstIP; a.dstPort = dstPort;
        a.severity = AlertSeverity::CRITICAL;
        a.mitreTechnique = "T1552.007";
        emitAlertDirect(a);
    }
}

void IDSEngine::detectPortScan(const QString& srcIP, int dstPort)
{
    QMutexLocker lk(&m_mutex);
    // DoS GUARD: srcIP is attacker-spoofable and a passive IDS sees every packet,
    // so an unbounded tracker map is a remote OOM. Refuse NEW sources past a cap
    // (existing trackers keep updating; the 10s window resets in place).
    static const int kMaxTrackers = 100000;
    if (m_portScanTrackers.size() >= kMaxTrackers && !m_portScanTrackers.contains(srcIP)) return;
    auto& tracker = m_portScanTrackers[srcIP];
    qint64 now = QDateTime::currentMSecsSinceEpoch();

    if (now - tracker.windowStart > 10000) {
        tracker.windowStart  = now;
        tracker.portsAttempted.clear();
    }

    tracker.portsAttempted.insert(dstPort);

    if (tracker.portsAttempted.size() > 30) {
        // UAF FIX: copy what we need from `tracker` BEFORE unlocking. Keeping the
        // reference across unlock() is unsafe — another thread inserting a new key
        // can rehash/realloc the map and dangle it. After emitting, re-lookup by
        // key (the old reference may be invalid) before clearing.
        const int portCount = tracker.portsAttempted.size();
        lk.unlock();
        IDSAlert a;
        a.ruleId   = "1004010";
        a.message  = QString("Port scan: %1 unique ports in 10s from %2")
                     .arg(portCount).arg(srcIP);
        a.srcIP    = srcIP;
        a.severity = AlertSeverity::MEDIUM;
        a.mitreTechnique = "T1046";
        emitAlertDirect(a);
        lk.relock();
        auto it = m_portScanTrackers.find(srcIP);
        if (it != m_portScanTrackers.end()) it->portsAttempted.clear();
    }
}

void IDSEngine::detectDNSTunnel(const QString& srcIP, const QByteArray& dnsPayload)
{
    if (dnsPayload.size() < 12) return;

    int freq[256] = {};
    for (unsigned char c : dnsPayload) freq[c]++;
    double entropy = 0.0;
    for (int i = 0; i < 256; i++) {
        if (freq[i] == 0) continue;
        double p = (double)freq[i] / dnsPayload.size();
        entropy -= p * qLn(p) / qLn(2.0);
    }

    if (entropy > 4.5 && dnsPayload.size() > 50) {
        IDSAlert a;
        a.ruleId   = "1006010";
        a.message  = QString("DNS tunnelling suspected from %1 (entropy=%.2f, len=%2)")
                     .arg(srcIP).arg(entropy).arg(dnsPayload.size());
        a.srcIP    = srcIP;
        a.severity = AlertSeverity::HIGH;
        a.mitreTechnique = "T1048.003";
        emitAlertDirect(a);
    }
}

void IDSEngine::trackConnection(const QString& srcIP, const QString& dstIP, int dstPort)
{
    QString key = srcIP + "->" + dstIP + ":" + QString::number(dstPort);
    QMutexLocker lk(&m_mutex);
    // DoS GUARD: key embeds the attacker-spoofable srcIP + dstIP:port, so a spoofed
    // flood would mint unbounded entries (each a QList) and OOM the IDS. Refuse new
    // keys past a cap (per-key lists are already bounded to 20 below).
    static const int kMaxConnKeys = 200000;
    if (m_connectionTimes.size() >= kMaxConnKeys && !m_connectionTimes.contains(key)) return;
    m_connectionTimes[key].append(QDateTime::currentMSecsSinceEpoch());

    while (m_connectionTimes[key].size() > 20)
        m_connectionTimes[key].removeFirst();
}

void IDSEngine::detectBeaconPatterns()
{
    // UAF FIX: collect alerts while holding the lock for the WHOLE iteration, then
    // emit after releasing it. The old code unlock()ed mid-loop while still holding
    // the map iterator `it` (and the `times` reference) — another thread inserting
    // into m_connectionTimes during that window invalidates both → crash.
    QList<IDSAlert> toEmit;
    {
        QMutexLocker lk(&m_mutex);
        for (auto it = m_connectionTimes.constBegin(); it != m_connectionTimes.constEnd(); ++it) {
            const QList<qint64>& times = it.value();
            if (times.size() < 8) continue;

            QList<qint64> intervals;
            for (int i = 1; i < times.size(); i++)
                intervals.append(times[i] - times[i-1]);

            double mean = 0;
            for (qint64 iv : intervals) mean += iv;
            mean /= intervals.size();
            double variance = 0;
            for (qint64 iv : intervals) variance += (iv - mean) * (iv - mean);
            variance /= intervals.size();

            double cv = (mean > 0) ? qSqrt(variance) / mean : 1.0;
            if (cv < 0.1 && mean > 0 && mean < 300000) {
                QString key    = it.key();
                IDSAlert a;
                a.ruleId   = "1007001";
                a.message  = QString("Beaconing detected: %1 (interval=%.1fs, CV=%.3f)")
                             .arg(key).arg(mean/1000.0).arg(cv);
                a.srcIP    = key.section("->", 0, 0);
                a.severity = AlertSeverity::HIGH;
                a.mitreTechnique = "T1071";
                toEmit.append(a);
            }
        }
    }
    for (IDSAlert& a : toEmit) emitAlertDirect(a);
}

void IDSEngine::emitAlert(const IDSSignature& sig, const QString& srcIP, const QString& dstIP,
                           int srcPort, int dstPort, const QString& proto)
{
    IDSAlert a;
    a.ruleId   = sig.sid;
    a.message  = sig.name;
    a.srcIP    = srcIP;  a.dstIP = dstIP;
    a.srcPort  = srcPort; a.dstPort = dstPort;
    a.protocol = proto;
    a.severity = sig.severity;
    a.mitreTechnique = sig.mitreTechnique;
    a.timestamp = QDateTime::currentDateTime();
    emitAlertDirect(a);
}

void IDSEngine::emitAlertDirect(IDSAlert& a)
{
    if (!a.timestamp.isValid()) a.timestamp = QDateTime::currentDateTime();

    QMutexLocker lk(&m_mutex);
    m_alerts.prepend(a);
    while (m_alerts.size() > MAX_ALERTS) m_alerts.removeLast();
    m_totalAlerts++;
    if (a.severity == AlertSeverity::CRITICAL) m_criticalCount++;
    lk.unlock();

    emit alertGenerated(a);
    if (a.severity == AlertSeverity::CRITICAL)
        emit criticalThreatDetected(a.srcIP, a.message);
}

void IDSEngine::addSignature(const QString& sid, const QString& name,
                              const QByteArray& pattern, AlertSeverity severity,
                              const QString& mitre, const QString& category)
{
    IDSSignature sig;
    sig.sid          = sid;
    sig.name         = name;
    sig.pattern      = pattern;
    sig.severity     = severity;
    sig.mitreTechnique = mitre;
    sig.category     = category;
    m_signatures.append(sig);
}

void IDSEngine::reloadRules()
{
    if (m_suricataProcess && m_suricataProcess->state() == QProcess::Running) {
        m_suricataProcess->write("reload-rules\n");
        emit logMessage("INFO", "[IDS] Suricata rules reload requested");
    }
}

void IDSEngine::writeCustomRule(const QString& rule)
{
    QFile f("/etc/suricata/rules/sentinel-custom.rules");
    if (f.open(QFile::Append)) {
        QTextStream ts(&f);
        ts << rule << "\n";
        reloadRules();
    }
}

void IDSEngine::updateSuricataRules()
{
    QProcess updater;
    updater.start("suricata-update");
    if (updater.waitForFinished(120000))
        emit logMessage("INFO", "[IDS] Suricata rules updated via suricata-update");
    else {
        emit logMessage("WARN", "[IDS] suricata-update timed out");
        updater.kill();
        updater.waitForFinished(1000);
    }
}

void IDSEngine::parseSuricataStats()
{
    if (!m_suricataProcess) return;

}

void IDSEngine::onSuricataOutput()
{
    if (!m_suricataProcess) return;
    QString out = m_suricataProcess->readAllStandardOutput();
    for (const QString& line : out.split('\n', Qt::SkipEmptyParts))
        emit logMessage("DEBUG", "[Suricata] " + line);
}

void IDSEngine::setMode(Mode mode)
{
    QMutexLocker lk(&m_mutex);
    m_mode = mode;
}

void IDSEngine::setHomeNetwork(const QString& cidr)
{
    QMutexLocker lk(&m_mutex);
    m_homeNetwork = cidr;
}

QVariantList IDSEngine::recentAlerts(int max) const
{
    QMutexLocker lk(&m_mutex);
    QVariantList out;
    for (int i = 0; i < qMin(max, m_alerts.size()); i++) {
        const IDSAlert& a = m_alerts[i];
        out.append(QVariantMap{
            {"rule_id",   a.ruleId},
            {"message",   a.message},
            {"src_ip",    a.srcIP},
            {"dst_ip",    a.dstIP},
            {"src_port",  a.srcPort},
            {"dst_port",  a.dstPort},
            {"severity",  (int)a.severity},
            {"mitre",     a.mitreTechnique},
            {"timestamp", a.timestamp.toString(Qt::ISODate)},
        });
    }
    return out;
}

QVariantMap IDSEngine::statistics() const
{
    QMutexLocker lk(&m_mutex);
    return {
        {"total_alerts",    m_totalAlerts},
        {"critical_alerts", m_criticalCount},
        {"signatures",      (int)m_signatures.size()},
        {"has_suricata",    m_hasSuricata},
        {"suricata_version",m_suricataVersion},
        {"mode",            m_mode == Mode::INLINE_IPS ? "IPS" : "IDS"},
    };
}
