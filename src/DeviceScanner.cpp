// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#include "DeviceScanner.h"
#include <QTcpSocket>
#include <QUdpSocket>
#include <QHostInfo>
#include <QHostAddress>
#include <QNetworkInterface>
#include <QProcess>
#include <QThread>
#include <QtConcurrent>
#include <QMutexLocker>
#include <QDateTime>
#include <QCryptographicHash>
#include <QFile>
#include <QDir>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QRegularExpression>

const QMap<int,QString> DeviceScanner::DANGEROUS_PORTS = {
    {21,   "FTP — credentials in cleartext"},
    {23,   "Telnet — cleartext remote access"},
    {135,  "MSRPC — Windows RPC (EternalBlue family)"},
    {137,  "NetBIOS Name Service"},
    {138,  "NetBIOS Datagram"},
    {139,  "NetBIOS Session / SMB v1"},
    {161,  "SNMP — often misconfigured, information leak"},
    {445,  "SMB — EternalBlue/WannaCry target"},
    {512,  "rexec — remote exec cleartext"},
    {513,  "rlogin — cleartext"},
    {514,  "rsh — cleartext shell"},
    {873,  "rsync — often exposes filesystem"},
    {1433, "MSSQL — database direct exposure"},
    {1521, "Oracle DB"},
    {2049, "NFS — network filesystem exposure"},
    {2375, "Docker API (unauthenticated)"},
    {2376, "Docker API TLS"},
    {3306, "MySQL — direct DB exposure"},
    {3389, "RDP — BlueKeep/DejaBlue target"},
    {4444, "Metasploit default listener"},
    {4899, "Radmin remote access"},
    {5432, "PostgreSQL — direct DB exposure"},
    {5900, "VNC — often unauthenticated"},
    {5985, "WinRM HTTP"},
    {5986, "WinRM HTTPS"},
    {6379, "Redis — usually unauthenticated"},
    {8080, "HTTP proxy / alt web — check auth"},
    {8443, "Alt HTTPS"},
    {9200, "Elasticsearch — usually unauthenticated"},
    {9300, "Elasticsearch cluster"},
    {11211,"Memcached — DDoS amplification risk"},
    {27017,"MongoDB — often unauthenticated"},
    {27018,"MongoDB"},
};

const QStringList DeviceScanner::RANSOMWARE_PROCESSES = {
    "WannaCry","wannacry","tasksche","mssecsvc","WanaDecryptor",
    "LockBit","lockbit","Ryuk","ryuk","REvil","revil","sodinokibi",
    "Conti","conti","BlackCat","blackcat","ALPHV","alphv",
    "Hive","hive","BlackByte","blackbyte","Cl0p","cl0p",
    "vssadmin","bcdedit","cipher","wbadmin",  
    "MedusaLocker","darkside","DarkSide","maze","Maze",
};

const QStringList DeviceScanner::MINER_STRINGS = {
    "xmrig","cpuminer","bfgminer","cgminer","minerd","ethminer",
    "nicehash","NiceHash","claymore","Claymore","stratum+tcp",
    "cryptonight","monero","xmr-stak","nanominer","srbminer",
    "teamredminer","lolminer","phoenixminer","t-rex",
};

DeviceScanner::DeviceScanner(QObject* parent) : QObject(parent)
{
    m_nam = new QNetworkAccessManager(this);

    for (auto it = DANGEROUS_PORTS.constBegin(); it != DANGEROUS_PORTS.constEnd(); ++it)
        m_dangerousPorts[it.key()] = it.value();
}

DeviceScanner::~DeviceScanner() {}

void DeviceScanner::scanDevice(const QString& ip, bool deepScan)
{
    emit logMessage("INFO", QString("[Scanner] Starting %1 scan of %2")
                    .arg(deepScan ? "deep" : "quick").arg(ip));
    emit scanStarted(ip);

    (void)QtConcurrent::run([this, ip, deepScan] {
        performScan(ip, deepScan);
    });
}

void DeviceScanner::scanSubnet(const QString& cidr, bool deepScan)
{
    
    QString network = cidr.section('/', 0, 0);
    int prefix = cidr.section('/', 1).toInt();
    if (prefix < 16 || prefix > 30) {
        emit logMessage("WARN", "[Scanner] CIDR prefix must be /16 to /30 for safety");
        return;
    }

    QHostAddress base(network);
    quint32 baseInt  = base.toIPv4Address();
    quint32 mask     = (0xFFFFFFFF << (32 - prefix));
    quint32 start    = (baseInt & mask) + 1;
    quint32 end      = (baseInt | ~mask) - 1;
    int total        = end - start + 1;

    emit logMessage("INFO", QString("[Scanner] Subnet scan %1: %2 addresses").arg(cidr).arg(total));

    QStringList ips;
    for (quint32 i = start; i <= end; i++)
        ips.append(QHostAddress(i).toString());

    scanDeviceList(ips, deepScan);
}

void DeviceScanner::scanDeviceList(const QStringList& ips, bool deepScan)
{
    m_scanning = true;
    int total = ips.size();
    int done  = 0;

    QList<QFuture<void>> futures;
    for (const QString& ip : ips) {
        while (futures.size() >= 16) {
            
            for (int i = futures.size()-1; i >= 0; i--) {
                if (futures[i].isFinished()) { futures.removeAt(i); done++; }
            }
            QThread::msleep(50);
        }
        emit progressUpdate(done, total);
        futures.append(QtConcurrent::run([this, ip, deepScan] {
            performScan(ip, deepScan);
        }));
    }
    
    for (auto& f : futures) f.waitForFinished();

    QMutexLocker lk(&m_mutex);
    m_scanning = false;
    emit subnetScanComplete(ips.isEmpty() ? "" : ips.first(),
                            m_totalScanned, m_threatsFound);
}

void DeviceScanner::performScan(const QString& ip, bool deepScan)
{
    qint64 t0 = QDateTime::currentMSecsSinceEpoch();
    // Scan targets must be real IPs (this engine sweeps a subnet's addresses). A
    // token starting with '-' would be interpreted as a `ping`/nmap OPTION
    // (argument injection). Reject anything that isn't a valid IP up front.
    if (QHostAddress(ip).isNull()) return;
    DeviceScanResult result;
    result.deviceIP  = ip;
    result.scanTime  = QDateTime::currentDateTime();

    QTcpSocket probe;
    probe.connectToHost(ip, 80);
    bool tcp80 = probe.waitForConnected(500);
    probe.close();
    QTcpSocket probe2;
    probe2.connectToHost(ip, 443);
    bool tcp443 = probe2.waitForConnected(500);
    probe2.close();
    result.reachable = tcp80 || tcp443;

    if (!result.reachable) {
        
        QProcess ping;
        ping.start("ping", {"-c","1","-W","1", ip});
        ping.waitForFinished(2000);
        result.reachable = (ping.exitCode() == 0);
    }

    if (!result.reachable) {
        result.scanDurationMs = QDateTime::currentMSecsSinceEpoch() - t0;
        QMutexLocker lk(&m_mutex);
        m_results[ip] = result;
        return;
    }

    result.hostname   = resolveHostname(ip);
    result.macAddress = getMacAddress(ip);
    result.osType     = detectOS(ip);

    emit logMessage("INFO", QString("[Scanner] %1 (%2) OS=%3 reachable")
                    .arg(ip, result.hostname, result.osType));

    result.openPorts = portScan(ip);
    for (const PortInfo& p : result.openPorts) {
        if (p.isThreat) {
            result.dangerousPorts.append(p);
            emit criticalPortOpen(ip, p.port, p.service);
        }
    }

    result.connections = getConnections(ip);
    for (const ConnectionInfo& c : result.connections) {
        if (c.isExternal) result.externalConnections.append(c);
        if (c.isMalicious) {
            result.maliciousConnections.append(c);
            emit maliciousConnectionFound(ip, c.remoteIP, c.maliciousReason);
        }
        if (c.isTorVPN)
            result.threats.append("VPN/Tor connection to " + c.remoteIP);
    }

    if (deepScan) {
        result.processes = getProcesses(ip);
        for (const ProcessInfo& p : result.processes) {
            if (p.isSuspicious) {
                result.suspiciousProcesses.append(p);
                result.threats.append("Suspicious process: " + p.name + " [" + p.suspiciousReason + "]");
            }
            if (p.hashKnownMalicious) {
                result.malwareDetected = true;
                result.threats.append("MALWARE: " + p.name + " hash matches " + p.sha256.left(16));
                emit malwareDetected(ip, p.name, p.suspiciousReason);
            }
        }
    }

    for (const ConnectionInfo& c : result.connections) {
        if (isC2Beacon(c)) {
            result.c2BeaconFound = true;
            result.threats.append("C2 beacon detected to " + c.remoteIP + ":" + QString::number(c.remotePort));
            result.mitreTechniques.append("T1071 - Application Layer Protocol (C2)");
        }
    }

    int smbConnections = 0;
    for (const ConnectionInfo& c : result.connections) {
        if (!c.isExternal && (c.remotePort==445||c.remotePort==3389||c.remotePort==5985))
            smbConnections++;
    }
    if (smbConnections > 5) {
        result.lateralMovement = true;
        result.threats.append(QString("Lateral movement: %1 internal SMB/RDP connections").arg(smbConnections));
        result.mitreTechniques.append("T1021 - Remote Services (Lateral Movement)");
    }

    correlateWithCVEs(result);

    result.threatLevel = assessThreat(result);

    if (!result.dangerousPorts.isEmpty())
        result.recommendations.append("Close or firewall these dangerous ports: " +
            [&]{ QStringList ps; for(auto&p:result.dangerousPorts) ps<<QString::number(p.port); return ps.join(","); }());
    if (result.malwareDetected)
        result.recommendations.append("IMMEDIATE: Isolate device and run full AV scan");
    if (result.ransomwareDetected)
        result.recommendations.append("CRITICAL: Isolate immediately, preserve memory dump, contact IR team");
    if (result.c2BeaconFound)
        result.recommendations.append("Block all outbound from this device, trace C2 infrastructure");
    if (result.lateralMovement)
        result.recommendations.append("Contain device, audit all accessed systems for compromise");

    result.scanDurationMs = QDateTime::currentMSecsSinceEpoch() - t0;

    {
        QMutexLocker lk(&m_mutex);
        m_results[ip] = result;
        m_totalScanned++;
        if (result.threatLevel >= DeviceThreatLevel::MEDIUM) m_threatsFound++;
    }

    emit scanCompleted(result);
    if (result.threatLevel >= DeviceThreatLevel::HIGH)
        emit threatFound(ip, result.threatLevel,
                         result.threats.isEmpty() ? "High risk device" : result.threats.join("; "));

    if (result.ransomwareDetected)
        emit ransomwareDetected(ip, result.threats.join("; "));

    emit logMessage(result.threatLevel >= DeviceThreatLevel::HIGH ? "CRIT" : "INFO",
                    QString("[Scanner] %1 complete: threat=%2 ports=%3 threats=%4 duration=%5ms")
                    .arg(ip).arg((int)result.threatLevel).arg(result.openPorts.size())
                    .arg(result.threats.size()).arg(result.scanDurationMs));
}

QList<PortInfo> DeviceScanner::portScan(const QString& ip)
{
    QList<PortInfo> results;

    // ARGUMENT-INJECTION GUARD: `ip` is passed as an argv token to nmap. nmap (no
    // shell here, but) interprets any token starting with '-' as an OPTION — a
    // value like "--script=…" or "-oN/path" would inject scanner flags. Only ever
    // hand nmap/ping a syntactically valid, canonicalized IP address.
    QHostAddress ha(ip);
    if (ha.isNull()) return results;
    const QString scanIp = ha.toString();

    QProcess nmapCheck;
    nmapCheck.start("which", {"nmap"});
    nmapCheck.waitForFinished(1000);
    bool hasNmap = (nmapCheck.exitCode() == 0);

    if (hasNmap) {
        QProcess nmap;
        QStringList args = {"-sV", "-T4", "--open", "-p",
            "21,22,23,25,53,80,110,135,137,139,143,161,443,445,"
            "512,513,514,587,993,995,1080,1194,1433,1521,1723,"
            "2049,2375,2376,3306,3389,4444,5432,5900,5985,6379,"
            "8000,8080,8443,8888,9000,9090,9200,10000,11211,27017",
            scanIp};
        nmap.start("nmap", args);
        nmap.waitForFinished(30000);

        QString out = nmap.readAllStandardOutput();
        for (const QString& line : out.split('\n')) {
            QRegularExpression re(R"((\d+)/tcp\s+open\s+(\S+)\s*(.*))");
            auto m = re.match(line);
            if (m.hasMatch()) {
                PortInfo pi;
                pi.port     = m.captured(1).toInt();
                pi.protocol = "TCP";
                pi.state    = "OPEN";
                pi.service  = m.captured(2);
                pi.version  = m.captured(3).trimmed();
                pi.isThreat = DANGEROUS_PORTS.contains(pi.port);
                if (pi.isThreat) pi.threatReason = DANGEROUS_PORTS[pi.port];
                results.append(pi);
            }
        }
        if (!results.isEmpty()) return results;
    }

    QList<int> portsToScan = {
        21,22,23,25,53,80,110,135,137,138,139,143,161,443,445,
        512,513,514,587,631,873,993,995,1080,1194,1433,1521,1723,
        2049,2082,2083,2086,2087,2095,2096,2375,2376,3306,3389,
        4444,4899,5432,5900,5985,5986,6379,8000,8080,8443,8888,
        9000,9090,9200,9300,10000,11211,27017,27018,
    };

    QMutex localMu;
    QList<QFuture<void>> futures;

    for (int port : portsToScan) {
        while (futures.size() >= 24) {
            for (int i = futures.size()-1; i >= 0; i--)
                if (futures[i].isFinished()) futures.removeAt(i);
            QThread::msleep(20);
        }
        futures.append(QtConcurrent::run([&, port] {
            QTcpSocket sock;
            sock.connectToHost(ip, port);
            bool open = sock.waitForConnected(400);
            sock.close();
            if (open) {
                PortInfo pi;
                pi.port     = port;
                pi.protocol = "TCP";
                pi.state    = "OPEN";
                pi.service  = serviceNameForPort(port);
                pi.version  = grabBanner(ip, port, "TCP");
                pi.isThreat = DANGEROUS_PORTS.contains(port);
                if (pi.isThreat) pi.threatReason = DANGEROUS_PORTS[port];
                QMutexLocker lk(&localMu);
                results.append(pi);
            }
        }));
    }
    for (auto& f : futures) f.waitForFinished();

    std::sort(results.begin(), results.end(), [](const PortInfo& a, const PortInfo& b){ return a.port<b.port; });
    return results;
}

QString DeviceScanner::serviceNameForPort(int port)
{
    static const QMap<int,QString> services = {
        {21,"FTP"},{22,"SSH"},{23,"Telnet"},{25,"SMTP"},{53,"DNS"},
        {80,"HTTP"},{110,"POP3"},{135,"MSRPC"},{137,"NetBIOS-NS"},
        {138,"NetBIOS-DG"},{139,"NetBIOS-SSN"},{143,"IMAP"},{161,"SNMP"},
        {443,"HTTPS"},{445,"SMB"},{512,"rexec"},{513,"rlogin"},{514,"rsh"},
        {587,"SMTP/TLS"},{873,"rsync"},{993,"IMAPS"},{995,"POP3S"},
        {1080,"SOCKS"},{1194,"OpenVPN"},{1433,"MSSQL"},{1521,"Oracle"},
        {1723,"PPTP"},{2049,"NFS"},{2375,"Docker"},{2376,"Docker-TLS"},
        {3306,"MySQL"},{3389,"RDP"},{4444,"Metasploit"},{4899,"Radmin"},
        {5432,"PostgreSQL"},{5900,"VNC"},{5985,"WinRM"},{5986,"WinRM-S"},
        {6379,"Redis"},{8080,"HTTP-Alt"},{8443,"HTTPS-Alt"},
        {9200,"Elasticsearch"},{9300,"ES-Cluster"},{11211,"Memcached"},
        {27017,"MongoDB"},{27018,"MongoDB-Alt"},
    };
    return services.value(port, QString("port-%1").arg(port));
}

QString DeviceScanner::grabBanner(const QString& ip, int port, const QString&)
{
    QTcpSocket sock;
    sock.connectToHost(ip, port);
    if (!sock.waitForConnected(500)) return {};
    
    if (port==80||port==8080)
        sock.write("HEAD / HTTP/1.0\r\nHost: " + ip.toUtf8() + "\r\n\r\n");
    else if (port==21||port==22||port==25||port==110)
        {}  
    if (sock.waitForReadyRead(600)) {
        QString banner = QString::fromLatin1(sock.readAll().left(256)).simplified();
        return banner;
    }
    return {};
}

QList<ConnectionInfo> DeviceScanner::getConnections(const QString& ip)
{
    QList<ConnectionInfo> conns;

    bool isLocal = (ip=="127.0.0.1"||ip=="localhost"||
                    QNetworkInterface::allAddresses().contains(QHostAddress(ip)));

    if (isLocal) {
        
        for (const QString& path : {"/proc/net/tcp","/proc/net/tcp6"}) {
            QFile f(path);
            if (!f.open(QFile::ReadOnly)) continue;
            QTextStream ts(&f);
            ts.readLine(); 
            while (!ts.atEnd()) {
                QString line = ts.readLine().trimmed();
                QStringList parts = line.split(QRegularExpression("\\s+"));
                if (parts.size() < 12) continue;

                auto hexToIP = [](const QString& hex) -> QString {
                    bool ok;
                    quint32 ip = hex.section(':', 0, 0).toUInt(&ok, 16);
                    if (!ok) return hex;
                    return QString("%1.%2.%3.%4")
                        .arg(ip & 0xFF).arg((ip>>8)&0xFF)
                        .arg((ip>>16)&0xFF).arg((ip>>24)&0xFF);
                };
                auto hexToPort = [](const QString& hex) -> int {
                    return hex.section(':', 1).toInt(nullptr, 16);
                };

                ConnectionInfo c;
                c.localIP    = hexToIP(parts[1]);
                c.localPort  = hexToPort(parts[1]);
                c.remoteIP   = hexToIP(parts[2]);
                c.remotePort = hexToPort(parts[2]);
                c.protocol   = path.contains("6") ? "TCP6" : "TCP";
                c.isExternal = !QHostAddress(c.remoteIP).isLoopback() &&
                               !QHostAddress(c.remoteIP).isLinkLocal() &&
                               !c.remoteIP.startsWith("10.") &&
                               !c.remoteIP.startsWith("192.168.") &&
                               !c.remoteIP.startsWith("172.");

                c.isMalicious   = checkIP(c.remoteIP, c.maliciousReason);
                c.isTorVPN      = false; 
                if (c.remotePort == 9050 || c.remotePort == 9001) {
                    c.isTorVPN   = true;
                    c.maliciousReason = "Tor SOCKS port";
                }

                if (c.remotePort > 0) conns.append(c);
            }
        }
    }
    return conns;
}

QList<ProcessInfo> DeviceScanner::getProcesses(const QString& ip)
{
    QList<ProcessInfo> procs;
    bool isLocal = (ip=="127.0.0.1"||ip=="localhost"||
                    QNetworkInterface::allAddresses().contains(QHostAddress(ip)));
    if (!isLocal) return procs; 

    QDir procDir("/proc");
    for (const QString& entry : procDir.entryList(QDir::Dirs|QDir::NoDotAndDotDot)) {
        bool ok; int pid = entry.toInt(&ok);
        if (!ok) continue;

        ProcessInfo p;
        p.pid = pid;

        QFile cmdFile(QString("/proc/%1/cmdline").arg(pid));
        if (cmdFile.open(QFile::ReadOnly)) {
            QByteArray raw = cmdFile.readAll();
            raw.replace('\0', ' ');
            p.cmdline = QString::fromLocal8Bit(raw).trimmed();
            p.name    = p.cmdline.section(' ', 0, 0).section('/', -1);
        }

        QFile statFile(QString("/proc/%1/stat").arg(pid));
        if (statFile.open(QFile::ReadOnly)) {
            QString stat = QString::fromLocal8Bit(statFile.readAll());
            p.name = stat.section('(', 1).section(')', 0, 0);
        }

        QFile exeLink(QString("/proc/%1/exe").arg(pid));
        p.executablePath = QFile::symLinkTarget(QString("/proc/%1/exe").arg(pid));

        QFile exeFile(p.executablePath);
        if (exeFile.open(QFile::ReadOnly)) {
            QCryptographicHash hasher(QCryptographicHash::Sha256);
            hasher.addData(&exeFile);
            p.sha256 = hasher.result().toHex();
            p.hashKnownMalicious = checkHash(p.sha256, p.suspiciousReason);
        }

        if (isRansomwareProcess(p.name, p.cmdline)) {
            p.isSuspicious     = true;
            p.suspiciousReason = "Ransomware indicator: " + p.name;
        }

        if (isCryptoMiner(p.name, p.cmdline)) {
            p.isSuspicious     = true;
            p.suspiciousReason = "Cryptominer: " + p.name;
        }

        if (p.cmdline.contains("base64 -d") || p.cmdline.contains("base64 --decode") ||
            p.cmdline.contains("curl | sh") || p.cmdline.contains("wget | sh") ||
            p.cmdline.contains("/dev/tcp/")  || p.cmdline.contains("nc -e") ||
            p.cmdline.contains("bash -i")    || p.cmdline.contains("python -c") ||
            p.cmdline.contains("perl -e")    || p.cmdline.contains("ruby -e")) {
            p.isSuspicious     = true;
            p.suspiciousReason = "Shell reverse/download pattern: " + p.cmdline.left(80);
        }

        procs.append(p);
    }
    return procs;
}

bool DeviceScanner::checkIP(const QString& ip, QString& reason) const
{
    QMutexLocker lk(&m_mutex);
    if (m_maliciousIPs.contains(ip)) { reason = "Known malicious IP"; return true; }
    
    static const QStringList c2Ranges = {
        "185.220.","198.96.155.","199.249.","204.85.191.",
        "23.129.64.","89.234.157.","185.100.87.",
    };
    for (const QString& r : c2Ranges)
        if (ip.startsWith(r)) { reason = "Known C2/Tor relay range"; return true; }
    return false;
}

bool DeviceScanner::checkHash(const QString& hash, QString& malwareName) const
{
    QMutexLocker lk(&m_mutex);
    if (m_maliciousHashes.contains(hash)) { malwareName=m_maliciousHashes[hash]; return true; }
    return false;
}

bool DeviceScanner::isRansomwareProcess(const QString& name, const QString& cmd) const
{
    for (const QString& s : RANSOMWARE_PROCESSES)
        if (name.contains(s,Qt::CaseInsensitive)||cmd.contains(s,Qt::CaseInsensitive)) return true;
    
    if ((cmd.contains("vssadmin") && cmd.contains("delete")) ||
        (cmd.contains("bcdedit")  && cmd.contains("recoveryenabled")) ||
        (cmd.contains("wbadmin")  && cmd.contains("delete")))
        return true;
    return false;
}

bool DeviceScanner::isCryptoMiner(const QString& name, const QString& cmd) const
{
    for (const QString& s : MINER_STRINGS)
        if (name.contains(s,Qt::CaseInsensitive)||cmd.contains(s,Qt::CaseInsensitive)) return true;
    if (cmd.contains("stratum+tcp://") || cmd.contains("pool.supportxmr.com") ||
        cmd.contains("hashvault")      || cmd.contains("--donate-level"))
        return true;
    return false;
}

bool DeviceScanner::isC2Beacon(const ConnectionInfo& conn) const
{
    
    static const QList<int> c2Ports = {4444,4445,1337,31337,8888,9999,6666,7777,12345,54321};
    if (c2Ports.contains(conn.remotePort) && conn.isExternal) return true;
    
    if (conn.remotePort==50050 || conn.remotePort==2083 || conn.remotePort==2087) return true;
    return false;
}

QString DeviceScanner::detectOS(const QString& ip)
{
    
    QProcess ping;
    ping.start("ping", {"-c","1","-W","1", ip});
    ping.waitForFinished(2000);
    QString out = ping.readAllStandardOutput();
    QRegularExpression ttlRx("ttl=(\\d+)");
    auto m = ttlRx.match(out.toLower());
    if (m.hasMatch()) {
        int ttl = m.captured(1).toInt();
        if (ttl >= 55 && ttl <= 64)  return "Linux/Unix";
        if (ttl >= 112 && ttl <= 128) return "Windows";
        if (ttl >= 250)               return "Cisco/Network";
        if (ttl >= 60  && ttl <= 70)  return "macOS/BSD";
    }

    QTcpSocket s;
    s.connectToHost(ip, 445);
    if (s.waitForConnected(400)) { s.close(); return "Windows"; }

    QTcpSocket ssh;
    ssh.connectToHost(ip, 22);
    if (ssh.waitForConnected(400)) {
        if (ssh.waitForReadyRead(500)) {
            QString banner = ssh.readAll();
            if (banner.contains("Ubuntu"))  return "Linux (Ubuntu)";
            if (banner.contains("Debian"))  return "Linux (Debian)";
            if (banner.contains("CentOS"))  return "Linux (CentOS)";
            if (banner.contains("OpenSSH")) return "Linux/Unix";
        }
        ssh.close();
    }
    return "Unknown";
}

QString DeviceScanner::resolveHostname(const QString& ip) const
{
    QHostInfo info = QHostInfo::fromName(ip);
    return info.hostName();
}

QString DeviceScanner::getMacAddress(const QString& ip) const
{
    
    QProcess arp;
    arp.start("arp", {"-n", ip});
    arp.waitForFinished(1000);
    QString out = arp.readAllStandardOutput();
    QRegularExpression macRx("([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}");
    auto m = macRx.match(out);
    return m.hasMatch() ? m.captured(0) : "Unknown";
}

void DeviceScanner::correlateWithCVEs(DeviceScanResult& result)
{
    
    static const QMap<int,QStringList> portCVEs = {
        {445,  {"CVE-2017-0144 (EternalBlue/WannaCry)","CVE-2020-0796 (SMBGhost)","CVE-2021-34527 (PrintNightmare)"}},
        {3389, {"CVE-2019-0708 (BlueKeep)","CVE-2019-1181 (DejaBlue)","CVE-2022-21990 (RDP RCE)"}},
        {21,   {"CVE-2011-2523 (vsftpd backdoor)","CVE-2015-3306 (ProFTPD RCE)"}},
        {80,   {"CVE-2021-44228 (Log4Shell via HTTP)","CVE-2022-22965 (Spring4Shell)"}},
        {9200, {"CVE-2014-3120 (ES RCE)","CVE-2015-1427 (Groovy sandbox escape)"}},
        {27017,{"CVE-2013-2132 (MongoDB auth bypass)"}},
        {6379, {"CVE-2015-4335 (Redis Lua RCE)","CVE-2022-0543 (Redis Lua sandbox escape)"}},
        {2375, {"CVE-2019-5736 (Docker runc escape)","CVE-2020-15257 (containerd escape)"}},
    };

    for (const PortInfo& p : result.openPorts) {
        if (portCVEs.contains(p.port)) {
            for (const QString& cve : portCVEs[p.port]) {
                result.exposedCVEs.append(cve);
                result.threats.append(QString("Port %1 (%2) exposed to %3").arg(p.port).arg(p.service, cve));
            }
        }
    }
}

DeviceThreatLevel DeviceScanner::assessThreat(DeviceScanResult& result)
{
    if (result.ransomwareDetected || result.malwareDetected) return DeviceThreatLevel::CRITICAL;
    if (result.c2BeaconFound || !result.maliciousConnections.isEmpty()) return DeviceThreatLevel::CRITICAL;
    if (result.rootkitSuspected) return DeviceThreatLevel::CRITICAL;

    int score = 0;
    score += result.dangerousPorts.size() * 2;
    score += result.maliciousConnections.size() * 10;
    score += result.suspiciousProcesses.size() * 5;
    score += result.threats.size();
    score += result.lateralMovement ? 15 : 0;
    score += result.cryptominerFound ? 10 : 0;
    score += result.exposedCVEs.size() * 2;
    score += !result.externalConnections.isEmpty() ? 2 : 0;

    if (score >= 30) return DeviceThreatLevel::HIGH;
    if (score >= 15) return DeviceThreatLevel::MEDIUM;
    if (score >= 5)  return DeviceThreatLevel::LOW;
    return DeviceThreatLevel::CLEAN;
}

DeviceScanResult DeviceScanner::lastResult(const QString& ip) const
{
    QMutexLocker lk(&m_mutex);
    return m_results.value(ip);
}

QVariantMap DeviceScanner::lastResultAsMap(const QString& ip) const
{
    QMutexLocker lk(&m_mutex);
    if (!m_results.contains(ip)) return {};
    const DeviceScanResult& r = m_results[ip];
    QVariantList ports;
    for (const PortInfo& p : r.openPorts)
        ports.append(QVariantMap{{"port",p.port},{"service",p.service},
                                  {"threat",p.isThreat},{"reason",p.threatReason},
                                  {"version",p.version}});
    QVariantList conns;
    for (const ConnectionInfo& c : r.externalConnections)
        conns.append(QVariantMap{{"remote",c.remoteIP},{"port",c.remotePort},
                                  {"malicious",c.isMalicious},{"reason",c.maliciousReason},
                                  {"tor_vpn",c.isTorVPN}});
    return {
        {"ip",            r.deviceIP},
        {"hostname",      r.hostname},
        {"os",            r.osType},
        {"reachable",     r.reachable},
        {"threat_level",  (int)r.threatLevel},
        {"threats",       r.threats},
        {"iocs",          r.iocs},
        {"mitre",         r.mitreTechniques},
        {"open_ports",    ports},
        {"ext_connections",conns},
        {"malware",       r.malwareDetected},
        {"ransomware",    r.ransomwareDetected},
        {"c2_beacon",     r.c2BeaconFound},
        {"lateral_move",  r.lateralMovement},
        {"exposed_cves",  r.exposedCVEs},
        {"recommendations",r.recommendations},
        {"scan_duration_ms", r.scanDurationMs},
        {"scan_time",     r.scanTime.toString(Qt::ISODate)},
    };
}

QList<DeviceScanResult> DeviceScanner::allResults() const
{
    QMutexLocker lk(&m_mutex);
    return m_results.values();
}

int DeviceScanner::pendingCount() const { return m_scanQueue.size(); }

void DeviceScanner::addMaliciousIP(const QString& ip, const QString& reason)
{
    QMutexLocker lk(&m_mutex);
    m_maliciousIPs.insert(ip);
}

void DeviceScanner::addMaliciousHash(const QString& hash, const QString& name)
{
    QMutexLocker lk(&m_mutex);
    m_maliciousHashes[hash] = name;
}

void DeviceScanner::addKnownVulnerablePort(int port, const QString& reason)
{
    QMutexLocker lk(&m_mutex);
    m_dangerousPorts[port] = reason;
}

void DeviceScanner::updateThreatIntel(const QVariantList& feeds)
{
    for (const QVariant& feed : feeds) {
        QVariantMap entry = feed.toMap();
        if (entry.contains("ip"))   addMaliciousIP(entry["ip"].toString(), entry["reason"].toString());
        if (entry.contains("hash")) addMaliciousHash(entry["hash"].toString(), entry["malware"].toString());
    }
}

QVariantMap DeviceScanner::statistics() const
{
    QMutexLocker lk(&m_mutex);
    return {
        {"total_scanned",   m_totalScanned},
        {"threats_found",   m_threatsFound},
        {"results_cached",  m_results.size()},
        {"malicious_ips",   (int)m_maliciousIPs.size()},
        {"malicious_hashes",(int)m_maliciousHashes.size()},
        {"scanning",        m_scanning},
    };
}
