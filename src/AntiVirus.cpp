// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#include "AntiVirus.h"
#include <QFile>
#include <QLocalSocket>
#include <QMutexLocker>
#include <QDateTime>
#include <QDir>
#include <QtMath>
#include <QProcess>

AntiVirus::AntiVirus(QObject* parent) : QObject(parent)
{
    checkClamAV();
    initYARARules();
}

QString AntiVirus::resolveClamdSocket() const
{
    // Honour an explicit override first, then the common distro locations.
    // Kali/Debian's clamav-daemon listens on /run/clamav/clamd.ctl; older docs
    // say /var/run/... (usually a symlink to /run, but not guaranteed).
    QStringList candidates;
    const QString env = qEnvironmentVariable("SENTINEL_CLAMD_SOCKET");
    if (!env.isEmpty()) candidates << env;
    candidates << "/run/clamav/clamd.ctl"
               << "/var/run/clamav/clamd.ctl"
               << "/run/clamav/clamd.sock"
               << "/var/run/clamd.scan/clamd.sock"
               << "/tmp/clamd.socket";
    for (const QString& c : candidates)
        if (QFile::exists(c)) return c;
    return QString();
}

void AntiVirus::checkClamAV()
{
    m_clamSocket = resolveClamdSocket();
    if (m_clamSocket.isEmpty()) {
        m_clamavAvailable = false;
        emit logMessage("WARN", "[AV] clamd socket not found (tried /run/clamav, "
                                "/var/run/clamav, …) — heuristic/YARA mode active; "
                                "start clamav-daemon to enable signature scanning");
        return;
    }
    QLocalSocket sock;
    sock.connectToServer(m_clamSocket);
    if (sock.waitForConnected(2000)) {
        m_clamavAvailable = true;
        sock.write("VERSION\n");
        sock.waitForReadyRead(1000);
        m_clamavVersion = QString::fromUtf8(sock.readAll()).trimmed();
        sock.disconnectFromServer();
        emit logMessage("INFO", QString("[AV] ClamAV available on %1: %2")
                                .arg(m_clamSocket, m_clamavVersion));
    } else {
        m_clamavAvailable = false;
        emit logMessage("WARN", "[AV] clamd socket present but not answering ("
                                + m_clamSocket + ") — heuristic/YARA mode active");
    }
}

bool AntiVirus::clamavReady()
{
    if (m_clamavAvailable) {
        // Re-emit availability ONCE here — the constructor's checkClamAV() fires
        // before FirewallEngine wires up logMessage(), so that first line is lost.
        // This runs on the first real scan, after the signal is connected, so the
        // operator actually SEES that signature scanning is on.
        if (!m_statusLogged) {
            m_statusLogged = true;
            emit logMessage("INFO", QString("[AV] ClamAV active on %1: %2")
                .arg(m_clamSocket.isEmpty() ? QStringLiteral("(clamd socket)") : m_clamSocket,
                     m_clamavVersion.isEmpty() ? QStringLiteral("ready") : m_clamavVersion));
        }
        return true;
    }
    // Not (yet) available — re-probe at most every 30s so the firewall picks up
    // clamd as soon as it finishes starting, without hammering on every scan.
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (now - m_lastClamProbeMs < 30000) return false;
    m_lastClamProbeMs = now;
    checkClamAV();
    return m_clamavAvailable;
}

void AntiVirus::initYARARules()
{
    
    m_signatures.append({"WannaCry.Ransomware",
        {QByteArray("WNcry@2ol7"), QByteArray("tasksche.exe")}, 1});

    // Mirai: requires busybox AND /bin/sh together (both common malware
    // markers in IoT binaries). Removed the bare ELF magic header pattern
    // which matched every ELF binary including stock GNU coreutils.
    m_signatures.append({"Mirai.Botnet",
        {QByteArray("busybox"),
         QByteArray("/bin/sh"),
         QByteArray("Mozilla/5.0")}, 3});

    // CobaltStrike: requires the unique "ReflectiveLoader" string. Dropped
    // the weak "\x00\x00\xbe\xef" 4-byte pattern which matched arbitrary
    // bytes in unrelated binaries (caused false positive on /bin/ls).
    m_signatures.append({"CobaltStrike.Beacon",
        {QByteArray("ReflectiveLoader"),
         QByteArray("beacon.dll"),
         QByteArray("malleable")}, 2});

    m_signatures.append({"Metasploit.Meterpreter",
        {QByteArray("metsrv.dll"),
         QByteArray("stdapi_")}, 1});

    m_signatures.append({"Mimikatz.CredDump",
        {QByteArray("sekurlsa"), QByteArray("lsass")}, 2});

    m_signatures.append({"EICAR.TestFile",
        {QByteArray("X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")}, 1});

    m_signatures.append({"Ransomware.EncryptedHeader",
        {QByteArray("WNCRY"),
         QByteArray("WANACRY!")}, 1});

    m_signatures.append({"XMRig.Miner",
        {QByteArray("stratum+tcp://"),
         QByteArray("donate.v2.xmrig.com")}, 1});

    m_signatures.append({"Sliver.C2",
        {QByteArray("SLIVER_VERSION"),
         QByteArray("implant/sliver")}, 1});

    m_signatures.append({"Emotet.Loader",
        {QByteArray("EmotetLoader"),
         QByteArray("NF2017")}, 1});

    m_signatures.append({"Empire.PowerShell",
        {QByteArray("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="),
         QByteArray("System.Reflection.Assembly")}, 2});

    m_signatures.append({"SuspiciousPE.Injection",
        {QByteArray("VirtualAlloc"),
         QByteArray("WriteProcessMemory"),
         QByteArray("CreateRemoteThread")}, 3});

    emit logMessage("INFO", QString("[AV] %1 YARA signatures loaded").arg(m_signatures.size()));
}

AVResult AntiVirus::scanFile(const QString& path)
{
    QFile f(path);
    if (!f.exists()) {
        return {false, "", "", 0.0, path, QDateTime::currentDateTime()};
    }

    if (clamavReady()) {
        AVResult r = scanWithClamAV(path);
        if (r.infected) {
            QMutexLocker lk(&m_mutex);
            m_infected++;
            m_results.prepend(r);
            while (m_results.size() > MAX_RESULTS) m_results.removeLast();
            lk.unlock();
            emit malwareFound(r);
            return r;
        }
    }

    if (f.open(QFile::ReadOnly)) {
        QByteArray data = f.read(10 * 1024 * 1024);  
        f.close();
        AVResult r = scanWithYARA(data, path);
        if (!r.infected) r = heuristicScan(data, path);
        if (r.infected) {
            QMutexLocker lk(&m_mutex);
            m_infected++;
            m_results.prepend(r);
            while (m_results.size() > MAX_RESULTS) m_results.removeLast();
            lk.unlock();
            emit malwareFound(r);
        }
        QMutexLocker lk(&m_mutex);
        m_scanned++;
        return r;
    }

    QMutexLocker lk(&m_mutex);
    m_scanned++;
    return {false, "CLEAN", "none", 0.0, path, QDateTime::currentDateTime()};
}

AVResult AntiVirus::scanBytes(const QByteArray& data, const QString& name)
{
    QMutexLocker lk(&m_mutex);
    m_scanned++;
    lk.unlock();

    AVResult r = scanWithYARA(data, name);
    if (!r.infected) r = heuristicScan(data, name);

    if (r.infected) {
        QMutexLocker lk2(&m_mutex);
        m_infected++;
        m_results.prepend(r);
        while (m_results.size() > MAX_RESULTS) m_results.removeLast();
        lk2.unlock();
        emit malwareFound(r);
    }
    return r;
}

AVResult AntiVirus::scanWithClamAV(const QString& path)
{
    AVResult r;
    r.filePath  = path;
    r.engine    = "clamav";
    r.timestamp = QDateTime::currentDateTime();

    QString socketPath = m_clamSocket.isEmpty() ? resolveClamdSocket() : m_clamSocket;
    QLocalSocket sock;
    sock.connectToServer(socketPath);
    if (!sock.waitForConnected(2000)) {
        m_clamavAvailable = false;   // re-probed/recovered by clamavReady()
        return r;
    }

    // SECURITY: clamd's SCAN command is newline-delimited and the path is sent
    // raw. A path containing a newline/CR (legal in Linux filenames; our temp
    // paths are built from semi-controlled components) would inject a second clamd
    // command. Refuse any path with control characters.
    for (const QChar ch : path) {
        if (ch.unicode() < 0x20) {
            emit logMessage("WARN", "[AV] refusing clamd scan — path contains control characters");
            sock.disconnectFromServer();
            return r;
        }
    }
    sock.write(QString("SCAN %1\n").arg(path).toUtf8());
    sock.waitForBytesWritten(1000);
    if (!sock.waitForReadyRead(15000)) {
        sock.disconnectFromServer();
        return r;
    }

    QString response = QString::fromUtf8(sock.readAll()).trimmed();
    sock.disconnectFromServer();

    if (response.contains("FOUND")) {
        r.infected    = true;
        r.malwareName = response.section(':', 1).replace("FOUND","").trimmed();
        r.confidence  = 0.99;
        emit logMessage("CRIT", QString("[AV] ClamAV FOUND: %1 in %2")
                        .arg(r.malwareName, path));
    } else if (response.contains("ERROR")) {
        emit logMessage("WARN", "[AV] ClamAV scan error: " + response);
    }
    return r;
}

AVResult AntiVirus::scanWithYARA(const QByteArray& data, const QString& name)
{
    AVResult r;
    r.filePath  = name;
    r.engine    = "yara";
    r.timestamp = QDateTime::currentDateTime();

    for (const YARARule& rule : m_signatures) {
        int matched = 0;
        for (const QByteArray& pattern : rule.patterns) {
            if (data.contains(pattern)) matched++;
        }
        if (matched >= rule.minMatches) {
            // A rule that meets its author-specified minMatches IS a positive. The
            // old `confidence >= 0.70` second gate silently neutralised every
            // multi-pattern signature whose ratio fell below 0.70 even when it hit
            // its required count — CobaltStrike(2/3=0.67), WannaCry/XMRig/Sliver/
            // Emotet(1/2=0.5) — releasing real malware. minMatches is the threshold;
            // confidence is the match ratio, kept for scoring/telemetry only.
            r.infected    = true;
            r.malwareName = rule.name;
            r.confidence  = (double)matched / rule.patterns.size();
            emit logMessage("WARN", QString("[AV] YARA match: %1 in %2 (%3/%4 patterns)")
                            .arg(rule.name, name).arg(matched).arg(rule.patterns.size()));
            return r;
        }
    }
    return r;
}

AVResult AntiVirus::heuristicScan(const QByteArray& data, const QString& name)
{
    AVResult r;
    r.filePath  = name;
    r.engine    = "heuristic";
    r.timestamp = QDateTime::currentDateTime();

    if (data.isEmpty()) return r;

    bool isPE = data.startsWith("MZ") && data.contains("PE\x00\x00");
    if (isPE) {
        
        double entropy = calculateEntropy(data);
        if (entropy > 7.0) {
            r.infected    = true;
            r.malwareName = "Heuristic.PackedExecutable";
            r.confidence  = 0.7;
            emit logMessage("WARN", QString("[AV] Heuristic: packed PE in %1 (entropy=%2)")
                            .arg(name, QString::number(entropy, 'f', 2)));
            return r;
        }

        if (!data.contains(".idata") && !data.contains("kernel32") && data.size() > 4096) {
            r.infected    = true;
            r.malwareName = "Heuristic.SuspiciousPE.NoImports";
            r.confidence  = 0.6;
            return r;
        }
    }

    bool isELF = data.startsWith("\x7f" "ELF");
    if (isELF) {
        double entropy = calculateEntropy(data);
        if (entropy > 7.2) {
            r.infected    = true;
            r.malwareName = "Heuristic.PackedELF";
            r.confidence  = 0.65;
            return r;
        }
        
        if (data.contains("UPX!") || data.contains("$Info: This file is packed")) {
            r.infected    = true;
            r.malwareName = "Heuristic.UPX.Packed";
            r.confidence  = 0.55;
            return r;
        }
    }

    QString text = QString::fromLatin1(data.left(65536));
    if (text.contains("eval(unescape(") || text.contains("eval(atob(") ||
        text.contains("String.fromCharCode") || text.contains("fromCodePoint")) {
        int obfCount = text.count("eval(") + text.count("unescape(") +
                       text.count("String.fromCharCode");
        if (obfCount > 3) {
            r.infected    = true;
            r.malwareName = "Heuristic.ObfuscatedScript";
            r.confidence  = qMin(0.85, obfCount * 0.15);
            return r;
        }
    }

    if (text.contains("AutoOpen") || text.contains("Document_Open") ||
        text.contains("Workbook_Open")) {
        if (text.contains("Shell") || text.contains("WScript") ||
            text.contains("CreateObject") || text.contains("DownloadFile")) {
            r.infected    = true;
            r.malwareName = "Heuristic.MacroDropper";
            r.confidence  = 0.8;
            return r;
        }
    }

    return r;
}

double AntiVirus::calculateEntropy(const QByteArray& data) const
{
    int freq[256] = {};
    for (unsigned char c : data) freq[c]++;
    double entropy = 0.0;
    for (int i = 0; i < 256; i++) {
        if (freq[i] == 0) continue;
        double p = (double)freq[i] / data.size();
        entropy -= p * qLn(p) / qLn(2.0);
    }
    return entropy;
}

void AntiVirus::updateSignatures()
{
    emit logMessage("INFO", "[AV] Updating ClamAV signatures via freshclam...");
    QProcess freshclam;
    freshclam.start("freshclam");
    if (freshclam.waitForFinished(120000)) {
        emit logMessage("INFO", "[AV] ClamAV signatures updated");
        
        checkClamAV();
    } else {
        emit logMessage("WARN", "[AV] freshclam timed out");
    }
}

QVariantList AntiVirus::recentResults(int max) const
{
    QMutexLocker lk(&m_mutex);
    QVariantList out;
    for (int i = 0; i < qMin(max, m_results.size()); i++) {
        const AVResult& r = m_results[i];
        out.append(QVariantMap{
            {"infected",  r.infected},
            {"malware",   r.malwareName},
            {"engine",    r.engine},
            {"confidence",r.confidence},
            {"file",      r.filePath},
            {"timestamp", r.timestamp.toString(Qt::ISODate)},
        });
    }
    return out;
}

QVariantMap AntiVirus::statistics() const
{
    QMutexLocker lk(&m_mutex);
    return {
        {"clamav_available", m_clamavAvailable.load()},
        {"clamav_version",   m_clamavVersion},
        {"yara_rules",       (int)m_signatures.size()},
        {"files_scanned",    m_scanned},
        {"infected_found",   m_infected},
    };
}
