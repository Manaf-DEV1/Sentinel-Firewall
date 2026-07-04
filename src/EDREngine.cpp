// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#include "EDREngine.h"
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QCryptographicHash>
#include <QMutexLocker>
#include <QDateTime>
#include <QProcess>
#include <QRegularExpression>

const QStringList EDREngine::MALICIOUS_PROC_NAMES = {
    "mimikatz","mimi","wce","fgdump","pwdump","gsecdump","cachedump",
    "nanodump","pypykatz","safetykatz","sharpkatz","rubeus","kekeo",
    "secretsdump","xmrig","cpuminer","ethminer","minerd","nbtscan",
    "masscan","zmap","meterpreter","cobalt","sliver","havoc",
    "covenant","empire","wmiexec","psexec","sshpass","hydra","medusa",
};

EDREngine::EDREngine(QObject* parent) : QObject(parent)
{
    m_procTimer = new QTimer(this);
    m_procTimer->setInterval(5000);  
    connect(m_procTimer, &QTimer::timeout, this, &EDREngine::scanProcesses);

    m_netTimer = new QTimer(this);
    m_netTimer->setInterval(10000);
    connect(m_netTimer, &QTimer::timeout, this, &EDREngine::scanNetworkConnections);

    m_whitelist = {
        "systemd","kernel","kthreadd","init","journald","rsyslog",
        "sshd","cron","atd","chronyd","NetworkManager","wpa_supplicant",
        "sentinel","suricata","clamd"
    };
}

EDREngine::~EDREngine() { stop(); }

void EDREngine::start()
{
    m_running = true;
    m_procTimer->start();
    m_netTimer->start();
    
    QMap<int, EDRProcess> procs = readAllProcesses();
    {
        QMutexLocker lk(&m_mutex);
        m_processes = procs;
    }
    emit logMessage("INFO", QString("[EDR] Started — monitoring %1 processes").arg(procs.size()));
}

void EDREngine::stop()
{
    m_running = false;
    m_procTimer->stop();
    m_netTimer->stop();
}

QMap<int, EDRProcess> EDREngine::readAllProcesses() const
{
    QMap<int, EDRProcess> result;
    QDir procDir("/proc");
    for (const QString& entry : procDir.entryList(QDir::Dirs | QDir::NoDotAndDotDot)) {
        bool ok; int pid = entry.toInt(&ok);
        if (!ok || pid <= 0) continue;

        EDRProcess p;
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
            
            QRegularExpression rx(R"(\d+ \((.+)\) \S+ (\d+))");
            auto m = rx.match(stat);
            if (m.hasMatch()) {
                p.name = m.captured(1);
                p.ppid = m.captured(2).toInt();
            }
        }

        p.exe = QFile::symLinkTarget(QString("/proc/%1/exe").arg(pid));

        if (!p.exe.isEmpty()) {
            QFile exeFile(p.exe);
            if (exeFile.open(QFile::ReadOnly)) {
                
                QCryptographicHash hasher(QCryptographicHash::Sha256);
                hasher.addData(exeFile.read(65536));
                p.sha256 = hasher.result().toHex();
            }
        }

        p.isSuspicious = isSuspicious(p);
        if (p.isSuspicious) {
            
            for (const QString& bad : MALICIOUS_PROC_NAMES) {
                if (p.name.contains(bad, Qt::CaseInsensitive) ||
                    p.cmdline.contains(bad, Qt::CaseInsensitive)) {
                    p.suspiciousReason = "Malicious process name: " + bad;
                    break;
                }
            }
        }

        result[pid] = p;
    }
    return result;
}

bool EDREngine::isSuspicious(const EDRProcess& p) const
{
    
    if (m_whitelist.contains(p.name)) return false;

    for (const QString& bad : MALICIOUS_PROC_NAMES) {
        if (p.name.contains(bad, Qt::CaseInsensitive) ||
            p.cmdline.contains(bad, Qt::CaseInsensitive)) return true;
    }

    if (!p.sha256.isEmpty() && m_malHashes.contains(p.sha256)) return true;

    QString exeLower = p.exe.toLower();
    if (!exeLower.isEmpty()) {
        if (exeLower.contains("/tmp/") || exeLower.contains("/dev/shm/") ||
            exeLower.contains("/var/tmp/") || exeLower.contains("/.")) return true;
    }

    QString cmdLower = p.cmdline.toLower();
    if (cmdLower.contains("base64 -d") || cmdLower.contains("base64 --decode") ||
        cmdLower.contains("curl | sh") || cmdLower.contains("wget | sh") ||
        cmdLower.contains("wget -q -O- | bash") ||
        cmdLower.contains("/dev/tcp/")  || cmdLower.contains("nc -e") ||
        cmdLower.contains("nc -l -p")  || cmdLower.contains("bash -i") ||
        cmdLower.contains("python -c") || cmdLower.contains("perl -e") ||
        cmdLower.contains("ruby -e")   || cmdLower.contains("php -r") ||
        cmdLower.contains("stratum+tcp://") || cmdLower.contains("pool.")) return true;

    return false;
}

void EDREngine::scanProcesses()
{
    if (!m_running) return;

    QMap<int, EDRProcess> current = readAllProcesses();
    detectNewProcesses(current);

    QMutexLocker lk(&m_mutex);
    m_processes = current;
}

void EDREngine::detectNewProcesses(const QMap<int, EDRProcess>& current)
{
    QMutexLocker lk(&m_mutex);
    QMap<int, EDRProcess> prev = m_processes;
    lk.unlock();

    for (auto it = current.constBegin(); it != current.constEnd(); ++it) {
        if (!prev.contains(it.key())) {
            const EDRProcess& p = it.value();
            if (p.isSuspicious) {
                lk.relock();
                m_threatsFound++;
                lk.unlock();
                emit threatProcessDetected(p);
                emit logMessage("WARN",
                    QString("[EDR] THREAT process: %1 (PID %2) — %3")
                    .arg(p.name).arg(p.pid).arg(p.suspiciousReason));
                emitEvent(EDREvent::ProcessCreate, p.pid, p.name,
                          "Suspicious: " + p.suspiciousReason, 3, "T1059");
            } else {
                emitEvent(EDREvent::ProcessCreate, p.pid, p.name,
                          p.cmdline.left(120), 0);
            }
        }
    }

    for (auto it = prev.constBegin(); it != prev.constEnd(); ++it) {
        if (!current.contains(it.key())) {
            emitEvent(EDREvent::ProcessTerminate, it.key(), it.value().name,
                      "Process exited", 0);
        }
    }
}

void EDREngine::scanNetworkConnections()
{
    if (!m_running) return;

    QFile tcpFile("/proc/net/tcp");
    if (!tcpFile.open(QFile::ReadOnly)) return;
    QString content = QString::fromLocal8Bit(tcpFile.readAll());
    int lines = content.count('\n');
    
    QMutexLocker lk(&m_mutex);
    m_eventsTotal++;  
}

void EDREngine::emitEvent(EDREvent::Type type, int pid, const QString& proc,
                           const QString& detail, int severity, const QString& mitre)
{
    EDREvent evt;
    evt.type      = type;
    evt.pid       = pid;
    evt.process   = proc;
    evt.detail    = detail;
    evt.severity  = severity;
    evt.mitre     = mitre;
    evt.timestamp = QDateTime::currentDateTime();

    QMutexLocker lk(&m_mutex);
    m_events.prepend(evt);
    while (m_events.size() > MAX_EVENTS) m_events.removeLast();
    m_eventsTotal++;

    if (severity >= 2) {
        lk.unlock();
        emit edrEvent(evt);
    }
}

void EDREngine::setProcessWhitelist(const QStringList& procs)
{
    QMutexLocker lk(&m_mutex);
    m_whitelist = QSet<QString>(procs.begin(), procs.end());
}

void EDREngine::addMaliciousHash(const QString& hash, const QString& name)
{
    QMutexLocker lk(&m_mutex);
    m_malHashes[hash] = name;
}

QVariantList EDREngine::runningProcesses() const
{
    QMutexLocker lk(&m_mutex);
    QVariantList out;
    for (const EDRProcess& p : m_processes) {
        out.append(QVariantMap{
            {"pid",         p.pid},
            {"name",        p.name},
            {"exe",         p.exe},
            {"cmdline",     p.cmdline.left(200)},
            {"suspicious",  p.isSuspicious},
            {"reason",      p.suspiciousReason},
            {"sha256",      p.sha256},
        });
    }
    return out;
}

QVariantList EDREngine::recentEvents(int max) const
{
    QMutexLocker lk(&m_mutex);
    QVariantList out;
    for (int i = 0; i < qMin(max, m_events.size()); i++) {
        const EDREvent& e = m_events[i];
        QVariantMap m;
        m["type"]      = (int)e.type;
        m["pid"]       = e.pid;
        m["process"]   = e.process;
        m["detail"]    = e.detail;
        m["severity"]  = e.severity;
        m["mitre"]     = e.mitre;
        m["timestamp"] = e.timestamp.toString(Qt::ISODate);
        out.append(m);
    }
    return out;
}

QVariantMap EDREngine::statistics() const
{
    QMutexLocker lk(&m_mutex);
    return {
        {"events_total",   m_eventsTotal},
        {"threats_found",  m_threatsFound},
        {"processes",      (int)m_processes.size()},
        {"mal_hashes",     (int)m_malHashes.size()},
        {"events_history", (int)m_events.size()},
    };
}
