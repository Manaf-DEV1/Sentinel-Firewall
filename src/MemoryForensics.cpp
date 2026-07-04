#include "MemoryForensics.h"
#include <QProcess>
#include <QFile>
#include <QFileInfo>
#include <QDir>
#include <QMutexLocker>
#include <QUuid>
#include <QRegularExpression>

MemoryForensics::MemoryForensics(QObject* parent) : QObject(parent) {}
MemoryForensics::~MemoryForensics() { stop(); }

bool MemoryForensics::probeVolatility()
{
    QStringList candidates = {"vol", "vol.py", "volatility3", "/usr/local/bin/vol"};
    for (const QString& c : candidates) {
        QProcess p;
        p.start(c, {"--help"});
        if (!p.waitForFinished(3000)) { p.kill(); p.waitForFinished(500); }
        if (p.exitCode() == 0) {
            m_volatilityPath = c;
            return true;
        }
    }
    QProcess p;
    p.start("python3", {"-c", "import volatility3; print(volatility3.__version__)"});
    if (!p.waitForFinished(3000)) { p.kill(); p.waitForFinished(500); }
    if (p.exitCode() == 0) {
        m_volatilityPath = "python3 -m volatility3";
        return true;
    }
    return false;
}

bool MemoryForensics::probeAVML()
{
    QProcess p;
    p.start("avml", {"--help"});
    if (!p.waitForFinished(2000)) { p.kill(); p.waitForFinished(500); }
    return p.exitCode() == 0 || p.exitCode() == 2;
}

QString MemoryForensics::volatilityCmd() const { return m_volatilityPath; }

void MemoryForensics::start()
{
    if (m_running) return;
    m_running = true;
    m_volatilityOk = probeVolatility();
    m_avmlOk = probeAVML();
    emit logMessage("INFO",
        QString("[MemoryForensics] Started - volatility=%1 avml=%2 path=%3")
            .arg(m_volatilityOk ? "yes" : "no")
            .arg(m_avmlOk ? "yes" : "no")
            .arg(m_volatilityPath.isEmpty() ? "missing" : m_volatilityPath));
    if (!m_volatilityOk) {
        emit logMessage("WARN", "[MemoryForensics] Volatility 3 missing - install: pip3 install volatility3");
    }
    if (!m_avmlOk) {
        emit logMessage("WARN", "[MemoryForensics] AVML missing - install from https://github.com/microsoft/avml");
    }
}

void MemoryForensics::stop() { m_running = false; }
bool MemoryForensics::isRunning() const { return m_running; }
bool MemoryForensics::isVolatilityAvailable() const { return m_volatilityOk; }
bool MemoryForensics::isAVMLAvailable() const { return m_avmlOk; }

QString MemoryForensics::captureLiveMemory(const QString& outputPath)
{
    if (!m_avmlOk) {
        emit logMessage("WARN", "[MemoryForensics] Cannot capture - AVML not available");
        return QString();
    }
    QFileInfo fi(outputPath);
    QDir().mkpath(fi.absolutePath());
    QProcess p;
    p.start("avml", {outputPath});
    if (!p.waitForFinished(120000)) { p.kill(); p.waitForFinished(500); }
    if (p.exitCode() == 0 && QFile::exists(outputPath)) {
        emit logMessage("INFO", QString("[MemoryForensics] Captured %1 (%2 MB)")
            .arg(outputPath).arg(QFileInfo(outputPath).size() / (1024*1024)));
        return outputPath;
    }
    return QString();
}

QStringList MemoryForensics::runVolatilityPlugin(const QString& dump, const QString& plugin, const QString& osHint) const
{
    QStringList result;
    QString cmd = m_volatilityPath;
    QStringList args;
    if (cmd.contains(' ')) {
        QStringList parts = cmd.split(' ');
        cmd = parts[0];
        args = parts.mid(1);
    }
    args << "-q" << "-f" << dump;
    QString fullPlugin = osHint + "." + plugin;
    args << fullPlugin;
    QProcess p;
    p.start(cmd, args);
    if (!p.waitForFinished(120000)) {
        p.kill();
        p.waitForFinished(500);
        return result;
    }
    QString output = QString::fromUtf8(p.readAllStandardOutput());
    return output.split('\n', Qt::SkipEmptyParts);
}

void MemoryForensics::parseProcesses(const QStringList& output, MemForensicReport& r) const
{
    QRegularExpression rowRe(R"(^\s*(0x[0-9a-fA-F]+)\s+(\d+)\s+(\d+)\s+(\S+))");
    for (const QString& line : output) {
        auto m = rowRe.match(line);
        if (!m.hasMatch()) continue;
        MemForensicProcess pr;
        pr.offset = m.captured(1);
        pr.pid    = m.captured(2).toInt();
        pr.ppid   = m.captured(3).toInt();
        pr.name   = m.captured(4);
        if (pr.ppid == 0 && pr.pid > 4) pr.hasUnusualParent = true;
        if (pr.name.toLower() == "system" && pr.pid != 4) pr.suspiciousIndicators.append("System.exe with non-4 PID");
        r.processes.append(pr);
    }
}

void MemoryForensics::parseConnections(const QStringList& output, MemForensicReport& r) const
{
    QRegularExpression connRe(R"(^\s*\d+\s+(TCP|UDP)\S*\s+(\S+):(\d+)\s+(\S+):(\d+)\s+(\S+)?\s*(\d+)?)");
    for (const QString& line : output) {
        auto m = connRe.match(line);
        if (!m.hasMatch()) continue;
        MemForensicConnection c;
        c.protocol   = m.captured(1);
        c.localAddr  = m.captured(2);
        c.localPort  = m.captured(3).toUShort();
        c.remoteAddr = m.captured(4);
        c.remotePort = m.captured(5).toUShort();
        c.state      = m.captured(6);
        c.pid        = m.captured(7).toInt();
        r.connections.append(c);
    }
}

void MemoryForensics::parseMalfind(const QStringList& output, MemForensicReport& r) const
{
    for (const QString& line : output) {
        if (line.contains("PAGE_EXECUTE_READWRITE") || line.contains("Process:") ||
            line.contains("Vad Tag:") || line.contains("MZ ")) {
            r.malfindHits.append(line.trimmed());
        }
    }
}

MemForensicReport MemoryForensics::analyzeDump(const QString& dumpPath, const QString& osHint)
{
    MemForensicReport r;
    r.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
    r.dumpPath = dumpPath;
    r.hostOS = osHint;
    r.analyzedAt = QDateTime::currentDateTimeUtc();
    qint64 startMs = QDateTime::currentMSecsSinceEpoch();

    if (!QFile::exists(dumpPath)) {
        r.verdict = "ERROR_FILE_NOT_FOUND";
        return r;
    }
    r.dumpSizeMB = QFileInfo(dumpPath).size() / (1024 * 1024);

    if (!m_volatilityOk) {
        r.verdict = "VOLATILITY_NOT_AVAILABLE";
        return r;
    }

    QString psListPlugin = (osHint == "windows") ? "pslist" : "pslist";
    QStringList procs = runVolatilityPlugin(dumpPath, psListPlugin, osHint);
    parseProcesses(procs, r);

    QString netPlugin = (osHint == "windows") ? "netscan" : "netstat";
    QStringList conns = runVolatilityPlugin(dumpPath, netPlugin, osHint);
    parseConnections(conns, r);

    if (osHint == "windows") {
        QStringList mal = runVolatilityPlugin(dumpPath, "malfind", osHint);
        parseMalfind(mal, r);
        QStringList ssdt = runVolatilityPlugin(dumpPath, "ssdt", osHint);
        for (const QString& l : ssdt) {
            if (l.contains("UNKNOWN") || l.contains("hooked")) r.rootkitIndicators.append(l.trimmed());
        }
        QStringList modules = runVolatilityPlugin(dumpPath, "modules", osHint);
        for (const QString& l : modules) {
            QString lower = l.toLower();
            if (lower.contains("temp") || lower.contains("appdata") || lower.contains("\\users\\")) {
                r.suspiciousModules.append(l.trimmed());
            }
        }
    } else {
        QStringList rkit = runVolatilityPlugin(dumpPath, "check_syscall", osHint);
        for (const QString& l : rkit) {
            if (l.contains("HOOKED") || l.contains("0x")) r.rootkitIndicators.append(l.trimmed());
        }
    }

    r.maliciousIndicators = r.malfindHits.size() + r.rootkitIndicators.size() +
                            r.apihookHits.size() + r.suspiciousModules.size();
    if (r.maliciousIndicators > 5) r.verdict = "MALICIOUS_HIGH";
    else if (r.maliciousIndicators > 2) r.verdict = "SUSPICIOUS";
    else if (r.maliciousIndicators > 0) r.verdict = "MONITOR";
    else r.verdict = "BENIGN";

    r.analysisTimeMs = QDateTime::currentMSecsSinceEpoch() - startMs;
    {
        QMutexLocker lk(&m_mutex);
        m_reports.append(r);
        while (m_reports.size() > 50) m_reports.removeFirst();
        m_total++;
        if (r.verdict.startsWith("MALICIOUS") || r.verdict == "SUSPICIOUS") m_malicious++;
    }
    if (!r.rootkitIndicators.isEmpty()) emit rootkitDetected(dumpPath, r.rootkitIndicators);
    emit analysisComplete(r);
    emit logMessage(r.verdict.startsWith("MALICIOUS") ? "CRIT" : "INFO",
        QString("[MemoryForensics] dump=%1 procs=%2 conns=%3 malfind=%4 rootkit=%5 verdict=%6 elapsed=%7ms")
            .arg(QFileInfo(dumpPath).fileName())
            .arg(r.processes.size()).arg(r.connections.size())
            .arg(r.malfindHits.size()).arg(r.rootkitIndicators.size())
            .arg(r.verdict).arg(r.analysisTimeMs));
    return r;
}

MemForensicReport MemoryForensics::analyzeLiveSystem()
{
    QString tmpDump = "/var/lib/sentinel/memdumps/live-" +
                      QDateTime::currentDateTimeUtc().toString("yyyyMMdd-HHmmss") + ".lime";
    QString captured = captureLiveMemory(tmpDump);
    if (captured.isEmpty()) {
        MemForensicReport r;
        r.verdict = "CAPTURE_FAILED";
        return r;
    }
    return analyzeDump(captured, "linux");
}

QList<MemForensicReport> MemoryForensics::recentReports(int limit) const
{
    QMutexLocker lk(&m_mutex);
    if (m_reports.size() <= limit) return m_reports;
    return m_reports.mid(m_reports.size() - limit);
}

QVariantMap MemoryForensics::stats() const
{
    QMutexLocker lk(&m_mutex);
    QVariantMap m;
    m["total_analyzed"]      = (qulonglong)m_total;
    m["malicious_found"]     = (qulonglong)m_malicious;
    m["volatility_available"]= m_volatilityOk;
    m["avml_available"]      = m_avmlOk;
    return m;
}
