// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#include "WindowsDeviceAgent.h"
#include <functional>
#include <QProcess>
#include <QThread>
#include <QtConcurrent>
#include <QMutexLocker>
#include <QDateTime>
#include <QRegularExpression>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QNetworkAccessManager>

const QStringList WindowsDeviceAgent::CREDENTIAL_DUMPERS = {
    "mimikatz","mimi.exe","sekurlsa","wce.exe","fgdump","pwdump",
    "gsecdump","cachedump","lsass","procdump","nanodump","pypykatz",
    "safetykatz","sharpkatz","kekeo","rubeus","impacket","secretsdump",
    "ntdsutil","vssadmin","diskshadow","esentutl"
};

const QStringList WindowsDeviceAgent::RANSOMWARE_PROCESSES = {
    "wannacry","tasksche","mssecsvc","WanaDecryptor",
    "LockBit","lockbit","ryuk","Ryuk","REvil","sodinokibi","revil",
    "conti","Conti","BlackCat","blackcat","ALPHV","cl0p","Cl0p",
    "hive","Hive","BlackByte","MedusaLocker","darkside","maze","Maze",
    "netwalker","NetWalker","babuk","Babuk","avaddon","grief"
};

const QStringList WindowsDeviceAgent::C2_FRAMEWORKS = {
    "cobaltstrike","CobaltStrike","beacon.dll","beaconhttpstager",
    "metasploit","meterpreter","empire","PowerShellEmpire",
    "sliver","Sliver","brute-ratel","havoc","Havoc",
    "covenant","Covenant","poshc2","POSHC2"
};

const QList<int> WindowsDeviceAgent::C2_PORTS = {
    50050, 4444, 4445, 8443, 8888, 9999, 1337, 31337,
    2083, 2087, 2096, 443, 80  
};

const QStringList WindowsDeviceAgent::SUSPICIOUS_PERSISTENCE_PATHS = {
    R"(SOFTWARE\Microsoft\Windows\CurrentVersion\Run)",
    R"(SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce)",
    R"(SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon)",
    R"(SYSTEM\CurrentControlSet\Services)",
    R"(SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options)",
    R"(SOFTWARE\Classes\exefile\shell\open\command)",
    R"(SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders)",
    R"(SOFTWARE\Policies\Microsoft\Windows\System\Scripts)"
};

WindowsDeviceAgent::WindowsDeviceAgent(QObject* parent) : QObject(parent)
{
    m_nam = new QNetworkAccessManager(this);
}

WindowsDeviceAgent::~WindowsDeviceAgent() {}

void WindowsDeviceAgent::setDomainCredentials(const QString& user, const QString& pass,
                                               const QString& domain)
{
    QMutexLocker lk(&m_mutex);
    m_domainUser = user;
    m_domainPass = pass;
    m_domainName = domain;
}

void WindowsDeviceAgent::setCVEChecker(std::function<QStringList(const QString&, const QString&)> checker)
{
    m_cveChecker = checker;
}

void WindowsDeviceAgent::scanDevice(const QString& ip, const QString& user,
                                     const QString& pass, const QString& domain)
{
    emit scanStarted(ip);
    QString u = user.isEmpty() ? m_domainUser : user;
    QString p = pass.isEmpty() ? m_domainPass : pass;
    QString d = domain.isEmpty() ? m_domainName : domain;
    (void)QtConcurrent::run([this, ip, u, p, d]{ performScan(ip, u, p, d); });
}

void WindowsDeviceAgent::scanDeviceList(const QStringList& ips,
                                         const QString& domainUser,
                                         const QString& domainPass)
{
    for (const QString& ip : ips) {
        scanDevice(ip, domainUser.isEmpty() ? m_domainUser : domainUser,
                   domainPass.isEmpty() ? m_domainPass : domainPass, m_domainName);
        QThread::msleep(200);  
    }
}

void WindowsDeviceAgent::performScan(const QString& ip, const QString& user,
                                      const QString& pass, const QString& domain)
{
    qint64 t0 = QDateTime::currentMSecsSinceEpoch();
    WindowsTelemetry t;
    t.deviceIP  = ip;
    t.scanTime  = QDateTime::currentDateTime();

    emit logMessage("INFO", QString("[WinAgent] Scanning %1 as %2\\%3").arg(ip, domain, user));

    t.osVersion     = collectOSInfo(ip, user, pass);
    t.processes     = collectProcesses(ip, user, pass);
    t.services      = collectServices(ip, user, pass);
    t.connections   = collectConnections(ip, user, pass);
    t.installedSoftware = collectInstalledSoftware(ip, user, pass);
    t.persistenceKeys   = collectPersistenceKeys(ip, user, pass);
    t.scheduledTasks    = collectScheduledTasks(ip, user, pass);
    t.loadedDrivers     = collectDrivers(ip, user, pass);
    t.eventLogAnomalies = collectEventLogAnomalies(ip, user, pass);

    matchCVEs(t);

    analyzeThreats(t);

    t.scanDurationMs = QDateTime::currentMSecsSinceEpoch() - t0;

    {
        QMutexLocker lk(&m_mutex);
        m_results[ip] = t;
        m_totalScanned++;
        if (t.threatLevel >= 2) m_threatsFound++;
    }

    emit scanCompleted(t);

    if (t.threatLevel >= 2)
        emit threatFound(ip, t.threatLevel, t.threats.join("; "));
    if (t.malwareDetected)
        emit malwareDetected(ip, t.threats.join("; "));
    if (t.credentialDump)
        emit credentialDumpDetected(ip);
    if (t.ransomwareDetected)
        emit ransomwareDetected(ip, t.threats.join("; "));

    emit logMessage(t.threatLevel >= 3 ? "CRIT" : "INFO",
                    QString("[WinAgent] %1 complete: OS=%2 threat=%3 procs=%4 duration=%5ms")
                    .arg(ip, t.osVersion.left(30)).arg(t.threatLevel)
                    .arg(t.processes.size()).arg(t.scanDurationMs));
}

QStringList WindowsDeviceAgent::runWMIQuery(const QString& ip, const QString& user,
                                             const QString& pass, const QString& wql)
{
    QStringList results;
    
    QStringList args;
    if (!ip.isEmpty() && ip != "127.0.0.1") {
        args << "/node:" + ip;
        if (!user.isEmpty()) {
            args << "/user:" + user;
            args << "/password:" + pass;
        }
    }
    args << "/format:csv";
    args << wql;

    QProcess proc;
    proc.setProgram("wmic");
    proc.setArguments(args);
    proc.start();
    if (!proc.waitForFinished(15000)) {

        return results;
    }

    QString output = QString::fromLocal8Bit(proc.readAllStandardOutput());
    
    QStringList lines = output.split('\n', Qt::SkipEmptyParts);
    for (int i = 2; i < lines.size(); i++)
        results.append(lines[i].trimmed());
    return results;
}

QString WindowsDeviceAgent::collectOSInfo(const QString& ip, const QString& user,
                                           const QString& pass)
{
    QStringList rows = runWMIQuery(ip, user, pass,
        "OS GET Caption,Version,BuildNumber,OSArchitecture,LastBootUpTime");
    if (!rows.isEmpty()) {
        QStringList cols = rows[0].split(',');
        if (cols.size() >= 4) {
            return cols.value(1) + " " + cols.value(2) + " (" + cols.value(3) + ")";
        }
    }
    return "Unknown Windows";
}

QVariantList WindowsDeviceAgent::collectProcesses(const QString& ip, const QString& user,
                                                   const QString& pass)
{
    QVariantList procs;
    QStringList rows = runWMIQuery(ip, user, pass,
        "PROCESS GET Name,ProcessId,CommandLine,ExecutablePath,WorkingSetSize");
    for (const QString& row : rows) {
        QStringList cols = row.split(',');
        if (cols.size() < 3) continue;
        QVariantMap p;
        p["name"]      = cols.value(1);
        p["pid"]       = cols.value(2).toInt();
        p["cmdline"]   = cols.value(3);
        p["path"]      = cols.value(4);
        p["mem_kb"]    = cols.value(5).toLongLong() / 1024;
        procs.append(p);
    }
    return procs;
}

QVariantList WindowsDeviceAgent::collectServices(const QString& ip, const QString& user,
                                                  const QString& pass)
{
    QVariantList services;
    QStringList rows = runWMIQuery(ip, user, pass,
        "SERVICE GET Name,DisplayName,State,StartMode,PathName,ProcessId");
    for (const QString& row : rows) {
        QStringList cols = row.split(',');
        if (cols.size() < 4) continue;
        QVariantMap s;
        s["name"]         = cols.value(1);
        s["display"]      = cols.value(2);
        s["state"]        = cols.value(3);
        s["start_mode"]   = cols.value(4);
        s["binary_path"]  = cols.value(5);
        services.append(s);
    }
    return services;
}

QVariantList WindowsDeviceAgent::collectConnections(const QString& ip, const QString& user,
                                                     const QString& pass)
{
    
    QVariantList conns;

    QStringList rows = runWMIQuery(ip, user, pass,
        "PATH Win32_TCPIPEndPoint GET LocalAddress,LocalPort,RemoteAddress,RemotePort,State");
    for (const QString& row : rows) {
        QStringList cols = row.split(',');
        if (cols.size() < 5) continue;
        QVariantMap c;
        c["local_ip"]    = cols.value(1);
        c["local_port"]  = cols.value(2).toInt();
        c["remote_ip"]   = cols.value(3);
        c["remote_port"] = cols.value(4).toInt();
        c["state"]       = cols.value(5);

        QString remIP    = c["remote_ip"].toString();
        bool external    = !remIP.isEmpty() && !remIP.startsWith("10.") &&
                           !remIP.startsWith("192.168.") && !remIP.startsWith("172.") &&
                           remIP != "0.0.0.0" && remIP != "::";
        c["is_external"] = external;
        c["is_c2"]       = isC2Communication(remIP, c["remote_port"].toInt());
        conns.append(c);
    }
    return conns;
}

QVariantList WindowsDeviceAgent::collectInstalledSoftware(const QString& ip, const QString& user,
                                                            const QString& pass)
{
    QVariantList software;
    QStringList rows = runWMIQuery(ip, user, pass,
        "PRODUCT GET Name,Version,Vendor,InstallDate");
    for (const QString& row : rows) {
        QStringList cols = row.split(',');
        if (cols.size() < 3) continue;
        QVariantMap s;
        s["name"]         = cols.value(1);
        s["version"]      = cols.value(2);
        s["vendor"]       = cols.value(3);
        s["install_date"] = cols.value(4);
        software.append(s);
    }
    return software;
}

QVariantList WindowsDeviceAgent::collectPersistenceKeys(const QString& ip, const QString& user,
                                                         const QString& pass)
{
    QVariantList keys;
    
    for (const QString& keyPath : SUSPICIOUS_PERSISTENCE_PATHS) {
        QStringList rows = runWMIQuery(ip, user, pass,
            QString("PATH StdRegProv CALL EnumValues hDefKey=&H80000002,sSubKeyName='%1'").arg(keyPath));
        if (!rows.isEmpty()) {
            for (const QString& val : rows) {
                if (val.trimmed().isEmpty()) continue;
                QVariantMap entry;
                entry["hive"]  = "HKLM";
                entry["key"]   = keyPath;
                entry["value"] = val.trimmed();
                entry["suspicious"] = isPersistenceKey(keyPath, val);
                keys.append(entry);
            }
        }
    }
    return keys;
}

QVariantList WindowsDeviceAgent::collectScheduledTasks(const QString& ip, const QString& user,
                                                        const QString& pass)
{
    QVariantList tasks;
    QStringList rows = runWMIQuery(ip, user, pass,
        "PATH Win32_ScheduledJob GET JobId,Name,Command,RunRepeatInterval,Status");
    for (const QString& row : rows) {
        QStringList cols = row.split(',');
        if (cols.size() < 3) continue;
        QVariantMap t;
        t["id"]      = cols.value(1);
        t["name"]    = cols.value(2);
        t["command"] = cols.value(3);
        t["status"]  = cols.value(5);
        
        QString cmd  = t["command"].toString().toLower();
        t["suspicious"] = cmd.contains("temp") || cmd.contains("appdata") ||
                          cmd.contains("-enc") || cmd.contains("iex") ||
                          cmd.contains("downloadstring") || cmd.contains("invoke-expression");
        tasks.append(t);
    }
    return tasks;
}

QVariantList WindowsDeviceAgent::collectDrivers(const QString& ip, const QString& user,
                                                  const QString& pass)
{
    QVariantList drivers;
    QStringList rows = runWMIQuery(ip, user, pass,
        "PATH Win32_SystemDriver GET Name,PathName,State,Status,Started");
    for (const QString& row : rows) {
        QStringList cols = row.split(',');
        if (cols.size() < 3) continue;
        QVariantMap d;
        d["name"]    = cols.value(1);
        d["path"]    = cols.value(2);
        d["state"]   = cols.value(3);
        d["started"] = cols.value(5) == "TRUE";
        
        QString path = d["path"].toString().toLower();
        d["suspicious"] = d["started"].toBool() &&
                          !path.startsWith("c:\\windows\\system32\\drivers") &&
                          !path.startsWith("c:\\windows\\syswow64");
        drivers.append(d);
    }
    return drivers;
}

QVariantList WindowsDeviceAgent::collectEventLogAnomalies(const QString& ip, const QString& user,
                                                            const QString& pass)
{
    QVariantList events;

    static const QList<int> watchEventIDs = {
        4625,4648,4688,4698,4720,4732,4756,4769,7045,4104,1102
    };

    for (int evtId : watchEventIDs) {
        QStringList rows = runWMIQuery(ip, user, pass,
            QString("NTEVENT WHERE (LogFile='Security' OR LogFile='System' OR LogFile='Application') "
                    "AND EventCode=%1 AND TimeGenerated > '%2'")
            .arg(evtId)
            .arg(QDateTime::currentDateTime().addDays(-1).toString("yyyyMMddHHmmss.000000+000")));
        for (const QString& row : rows) {
            QStringList cols = row.split(',');
            QVariantMap evt;
            evt["event_id"] = evtId;
            evt["source"]   = cols.value(2);
            evt["message"]  = cols.value(3).left(500);
            evt["time"]     = cols.value(4);
            events.append(evt);
        }
    }
    return events;
}

void WindowsDeviceAgent::matchCVEs(WindowsTelemetry& t)
{
    if (!m_cveChecker) return;
    for (const QVariant& sv : t.installedSoftware) {
        QVariantMap s = sv.toMap();
        QString name    = s["name"].toString();
        QString version = s["version"].toString();
        QStringList cves = m_cveChecker(name, version);
        for (const QString& cve : cves) {
            t.vulnerableSoftware.append(name + " " + version + " → " + cve);
            emit vulnerableSoftwareFound(t.deviceIP, name + " " + version, cve);
        }
    }
}

void WindowsDeviceAgent::analyzeThreats(WindowsTelemetry& t)
{
    int score = 0;

    for (const QVariant& pv : t.processes) {
        QVariantMap p = pv.toMap();
        QString name  = p["name"].toString();
        QString cmd   = p["cmdline"].toString();
        QString path  = p["path"].toString();

        if (isCredentialDumper(name, cmd)) {
            t.credentialDump = true;
            t.threats.append("CREDENTIAL DUMP: " + name + " — " + cmd.left(100));
            t.mitreTechniques.append("T1003 - OS Credential Dumping");
            score += 30;
            t.suspiciousProcesses.append(name);
        }
        if (isRansomwareProcess(name, cmd)) {
            t.ransomwareDetected = true;
            t.threats.append("RANSOMWARE: " + name);
            t.mitreTechniques.append("T1486 - Data Encrypted for Impact");
            score += 40;
        }
        for (const QString& c2 : C2_FRAMEWORKS) {
            if (name.contains(c2, Qt::CaseInsensitive) || cmd.contains(c2, Qt::CaseInsensitive)) {
                t.c2Detected = true;
                t.threats.append("C2 FRAMEWORK: " + name);
                t.mitreTechniques.append("T1219 - Remote Access Software");
                score += 35;
                break;
            }
        }
        
        QString lpath = path.toLower();
        if (lpath.contains("\\temp\\") || lpath.contains("\\appdata\\local\\temp\\") ||
            lpath.contains("\\public\\") || lpath.contains("\\perflogs\\")) {
            t.threats.append("Process from suspicious path: " + name + " → " + path);
            t.mitreTechniques.append("T1036 - Masquerading");
            score += 10;
            t.suspiciousProcesses.append(name);
        }
        
        if ((name.contains("powershell",Qt::CaseInsensitive) ||
             name.contains("pwsh",Qt::CaseInsensitive)) &&
            (cmd.contains("-enc ",Qt::CaseInsensitive) ||
             cmd.contains("-encodedcommand",Qt::CaseInsensitive))) {
            t.threats.append("Encoded PowerShell: " + cmd.left(200));
            t.mitreTechniques.append("T1059.001 - PowerShell");
            score += 15;
        }
        
        for (const QString& lolbas : QStringList{
                "certutil.exe","bitsadmin.exe","mshta.exe","regsvr32.exe",
                "rundll32.exe","wscript.exe","cscript.exe","msbuild.exe",
                "installutil.exe","regasm.exe","regsvcs.exe","msiexec.exe"}) {
            if (name.toLower() == lolbas && !path.toLower().startsWith("c:\\windows\\system32")) {
                t.threats.append("LOLBAS from non-system path: " + name);
                score += 15;
                break;
            }
        }
    }

    for (const QVariant& cv : t.connections) {
        QVariantMap c = cv.toMap();
        if (c["is_c2"].toBool()) {
            t.c2Detected = true;
            t.threats.append("C2 connection: " + c["remote_ip"].toString() +
                              ":" + c["remote_port"].toString());
            t.mitreTechniques.append("T1071 - Application Layer Protocol (C2)");
            score += 25;
            t.maliciousConnections.append(c["remote_ip"].toString());
        }
        if (c["is_external"].toBool())
            t.externalConnections.append(c["remote_ip"].toString() + ":" +
                                          c["remote_port"].toString());
    }

    for (const QVariant& sv : t.services) {
        QVariantMap s = sv.toMap();
        QString path  = s["binary_path"].toString().toLower();
        
        if (s["state"].toString() == "Running" && !path.isEmpty() &&
            !path.startsWith("c:\\windows") && !path.startsWith("c:\\program files")) {
            t.threats.append("Suspicious service binary: " + s["name"].toString() + " → " + path);
            t.mitreTechniques.append("T1543.003 - Windows Service");
            score += 12;
            t.suspiciousServices.append(s["name"].toString());
        }
    }

    int suspiciousPersistence = 0;
    for (const QVariant& kv : t.persistenceKeys) {
        if (kv.toMap().value("suspicious",false).toBool()) {
            suspiciousPersistence++;
            t.threats.append("Suspicious persistence: " + kv.toMap()["value"].toString().left(80));
            t.mitreTechniques.append("T1547 - Boot/Logon Autostart");
        }
    }
    score += suspiciousPersistence * 8;

    for (const QVariant& dv : t.loadedDrivers) {
        if (dv.toMap().value("suspicious",false).toBool()) {
            t.threats.append("Unsigned driver from non-system path: " +
                             dv.toMap()["name"].toString());
            t.mitreTechniques.append("T1014 - Rootkit");
            score += 20;
            t.unsignedDrivers.append(dv.toMap()["name"].toString());
        }
    }

    for (const QVariant& tv : t.scheduledTasks) {
        if (tv.toMap().value("suspicious",false).toBool()) {
            t.suspiciousTasks.append(tv.toMap()["name"].toString());
            t.threats.append("Suspicious scheduled task: " + tv.toMap()["command"].toString().left(100));
            t.mitreTechniques.append("T1053.005 - Scheduled Task/Job");
            score += 10;
        }
    }

    if (!t.vulnerableSoftware.isEmpty()) {
        score += t.vulnerableSoftware.size() * 5;
        for (const QString& vs : t.vulnerableSoftware)
            t.threats.append("Vulnerable software: " + vs);
    }

    int failedLogons = 0;
    for (const QVariant& ev : t.eventLogAnomalies) {
        int evtId = ev.toMap()["event_id"].toInt();
        if (evtId == 4625) failedLogons++;
        if (evtId == 1102) {  
            t.threats.append("CRITICAL: Security audit log was cleared");
            t.mitreTechniques.append("T1070.001 - Clear Windows Event Logs");
            score += 30;
        }
        if (evtId == 7045) {  
            t.threats.append("New service installed (7045): " +
                             ev.toMap()["message"].toString().left(100));
            score += 8;
        }
    }
    if (failedLogons > 50) {
        t.threats.append(QString("Brute force: %1 failed logons in 24h").arg(failedLogons));
        t.mitreTechniques.append("T1110 - Brute Force");
        score += qMin(30, failedLogons / 5);
    }

    if (t.ransomwareDetected || t.credentialDump)         t.threatLevel = 4;
    else if (t.c2Detected || score >= 50)                  t.threatLevel = 4;
    else if (score >= 35)                                   t.threatLevel = 3;
    else if (score >= 20)                                   t.threatLevel = 2;
    else if (score >= 8)                                    t.threatLevel = 1;
    else                                                    t.threatLevel = 0;

    t.malwareDetected = t.ransomwareDetected || t.c2Detected || t.credentialDump;

    if (t.credentialDump)
        t.recommendations.append("IMMEDIATE: Reset ALL credentials — credential dumping detected");
    if (t.ransomwareDetected)
        t.recommendations.append("IMMEDIATE: Isolate device, DO NOT shut down, preserve evidence");
    if (t.c2Detected)
        t.recommendations.append("Block all outbound traffic from this device, trace C2 infrastructure");
    if (!t.unsignedDrivers.isEmpty())
        t.recommendations.append("Investigate unsigned drivers — possible rootkit: " +
                                  t.unsignedDrivers.join(", "));
    if (!t.vulnerableSoftware.isEmpty())
        t.recommendations.append("Patch vulnerable software: " + t.vulnerableSoftware.join("; ").left(200));
    if (!t.suspiciousTasks.isEmpty())
        t.recommendations.append("Remove suspicious scheduled tasks: " + t.suspiciousTasks.join(", "));

    t.mitreTechniques.removeDuplicates();
}

bool WindowsDeviceAgent::isCredentialDumper(const QString& name, const QString& cmd)
{
    for (const QString& s : CREDENTIAL_DUMPERS)
        if (name.contains(s,Qt::CaseInsensitive)||cmd.contains(s,Qt::CaseInsensitive)) return true;
    
    if ((name.contains("procdump",Qt::CaseInsensitive) ||
         cmd.contains("procdump",Qt::CaseInsensitive)) &&
        cmd.contains("lsass",Qt::CaseInsensitive)) return true;
    return false;
}

bool WindowsDeviceAgent::isRansomwareProcess(const QString& name, const QString& cmd)
{
    for (const QString& s : RANSOMWARE_PROCESSES)
        if (name.contains(s,Qt::CaseInsensitive)||cmd.contains(s,Qt::CaseInsensitive)) return true;
    if ((cmd.contains("vssadmin") && cmd.contains("delete")) ||
        (cmd.contains("bcdedit")  && (cmd.contains("no") && cmd.contains("recoveryenabled"))) ||
        (cmd.contains("wbadmin")  && cmd.contains("delete"))) return true;
    return false;
}

bool WindowsDeviceAgent::isC2Communication(const QString& ip, int port)
{
    if (ip.isEmpty() || ip=="0.0.0.0" || ip=="::") return false;
    if (C2_PORTS.contains(port) && port != 443 && port != 80) return true;
    
    static const QStringList c2Ranges = {
        "185.220.","198.96.155.","199.249.","204.85.191.",
        "45.142.212.","45.147.230.","94.23.","185.100.87.",
    };
    for (const QString& r : c2Ranges)
        if (ip.startsWith(r)) return true;
    return false;
}

bool WindowsDeviceAgent::isPersistenceKey(const QString& keyPath, const QString& value)
{
    
    QString v = value.toLower();
    return v.contains("\\temp\\") || v.contains("\\appdata\\") ||
           v.contains("http://") || v.contains("https://") ||
           v.contains(".ps1") || v.contains(".vbs") || v.contains(".bat") ||
           v.contains("powershell") || v.contains("cmd.exe /c") ||
           v.contains("wscript") || v.contains("cscript") ||
           v.contains("regsvr32") || v.contains("mshta");
}

WindowsTelemetry WindowsDeviceAgent::lastResult(const QString& ip) const
{
    QMutexLocker lk(&m_mutex);
    return m_results.value(ip);
}

QVariantMap WindowsDeviceAgent::lastResultAsMap(const QString& ip) const
{
    QMutexLocker lk(&m_mutex);
    if (!m_results.contains(ip)) return {};
    const WindowsTelemetry& t = m_results[ip];
    return {
        {"ip",                t.deviceIP},
        {"hostname",          t.hostname},
        {"os",                t.osVersion},
        {"threat_level",      t.threatLevel},
        {"threats",           t.threats},
        {"mitre_techniques",  t.mitreTechniques},
        {"malware",           t.malwareDetected},
        {"ransomware",        t.ransomwareDetected},
        {"c2_detected",       t.c2Detected},
        {"credential_dump",   t.credentialDump},
        {"lateral_movement",  t.lateralMovement},
        {"processes",         (int)t.processes.size()},
        {"suspicious_procs",  t.suspiciousProcesses},
        {"suspicious_svcs",   t.suspiciousServices},
        {"unsigned_drivers",  t.unsignedDrivers},
        {"vulnerable_sw",     t.vulnerableSoftware},
        {"ext_connections",   t.externalConnections},
        {"recommendations",   t.recommendations},
        {"scan_duration_ms",  t.scanDurationMs},
        {"scan_time",         t.scanTime.toString(Qt::ISODate)},
    };
}

QVariantList WindowsDeviceAgent::allResultsAsMaps() const
{
    QMutexLocker lk(&m_mutex);
    QVariantList out;
    for (const WindowsTelemetry& t : m_results)
        out.append(const_cast<WindowsDeviceAgent*>(this)->lastResultAsMap(t.deviceIP));
    return out;
}

QVariantMap WindowsDeviceAgent::statistics() const
{
    QMutexLocker lk(&m_mutex);
    return {
        {"total_scanned",  m_totalScanned},
        {"threats_found",  m_threatsFound},
        {"cached_results", (int)m_results.size()},
    };
}
