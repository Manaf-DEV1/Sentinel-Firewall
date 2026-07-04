#include "HealthMonitor.h"
#include "FirewallEngine.h"
#include "RuleEngine.h"
#include "IDSEngine.h"
#include "EBPFLoader.h"
#include "VPNTorDetector.h"
#include "UEBAEngine.h"
#include "EDREngine.h"
#include "DLPEngine.h"
#include "AntiVirus.h"
#include "GeoBlocker.h"
#include "JA4Fingerprinter.h"
#include "EncryptedTrafficAnalyst.h"
#include "DNSFirewall.h"
#include "BeaconDetector.h"
#include "HoneypotEngine.h"
#include "DeceptionEngine.h"
#include "SandboxDetonator.h"
#include "DeviceFingerprint.h"
#include "DeviceScanner.h"
#include "SOAREngine.h"
#include "XDREngine.h"
#include "AIOrchestrator.h"
#include "OllamaBridge.h"
#include "PenTesterAgent.h"
#include "RedTeamHunter.h"
#include "AIPentestDefense.h"
#include "AICodeContextAnalyzer.h"
#include "PolymorphicAnalyzer.h"
#include "IDAEngine.h"
#include "OTProtocolParser.h"
#include "MemoryForensics.h"
#include "ForensicTimeline.h"
#include "YARARuleManager.h"
#include "SigmaHunter.h"
#include "D3FENDMapper.h"
#include "DarkwebMonitor.h"
#include "WAFEngine.h"
#include "ContainerSecurity.h"
#include "EmailDLP.h"
#include "PostExploitLogger.h"
#include "CommanderAutoFix.h"
#include "MLTrainer.h"
#include "CloudConnector.h"
#include "VulnerabilityFeedEngine.h"
#include "SignatureUpdater.h"
#include "APIServer.h"
#include "ZTNABroker.h"
#include "DeviceController.h"
#include "DepartmentManager.h"
#include "DecompilerEngine.h"
#include "InlineAnalysisBroker.h"
#include <QMutexLocker>

HealthMonitor::HealthMonitor(QObject* parent) : QObject(parent)
{
    m_timer = new QTimer(this);
    connect(m_timer, &QTimer::timeout, this, &HealthMonitor::onCheckTimer);
}

HealthMonitor::~HealthMonitor() { stop(); }

void HealthMonitor::setFirewallEngine(FirewallEngine* fw) { m_fw = fw; }
void HealthMonitor::setCheckIntervalSec(int sec) { m_intervalSec = sec; }

void HealthMonitor::start()
{
    if (m_running) return;
    m_running = true;
    m_timer->start(m_intervalSec * 1000);
    emit logMessage("INFO",
        QString("[HealthMonitor] Started - polling all engines every %1s").arg(m_intervalSec));
    QTimer::singleShot(15000, this, &HealthMonitor::onCheckTimer);
}

void HealthMonitor::stop()
{
    m_running = false;
    if (m_timer) m_timer->stop();
}

bool HealthMonitor::isRunning() const { return m_running; }

EngineHealth HealthMonitor::computeHealthFromStats(const QString& name, bool running,
                                                     const QVariantMap& stats, QString& reasonOut)
{
    if (!running) {
        reasonOut = "engine reports not running";
        return EngineHealth::RED;
    }
    QStringList warnings;
    if (stats.contains("errors") && stats.value("errors").toInt() > 50) {
        warnings.append(QString("error count high (%1)").arg(stats.value("errors").toInt()));
    }
    if (name == "OllamaBridge" && stats.value("healthy").toBool() == false) {
        warnings.append("not connected to Ollama daemon");   // key is "healthy", not "connected"
    }
    if (name == "Suricata" && stats.value("packets_seen").toLongLong() == 0 && stats.contains("packets_seen")) {
        warnings.append("zero packets seen (interface idle?)");
    }
    if (name == "JA4Fingerprinter" && stats.value("fingerprints_loaded").toInt() < 100000) {
        warnings.append(QString("only %1 fingerprints loaded (expected ~308k)")
            .arg(stats.value("fingerprints_loaded").toInt()));
    }
    if (name == "IDAEngine") {
        if (stats.value("capstone_available").toBool() == false) warnings.append("Capstone missing");
        if (stats.value("unicorn_available").toBool() == false)  warnings.append("Unicorn missing");
    }
    if (name == "MemoryForensics" && stats.value("volatility_available").toBool() == false) {
        warnings.append("Volatility 3 not installed");
    }
    if (name == "SandboxDetonator" && stats.value("bubblewrap_ok").toBool() == false &&
        stats.value("strace_ok").toBool() == false) {
        warnings.append("no sandbox tools (bubblewrap or strace)");
    }
    if (name == "ContainerSecurity" && stats.value("falco_running").toBool() == false &&
        stats.value("docker_present").toBool() == false) {
        warnings.append("neither Falco nor Docker available");
    }
    if (!warnings.isEmpty()) {
        reasonOut = warnings.join("; ");
        return EngineHealth::YELLOW;
    }
    reasonOut = "operational";
    return EngineHealth::GREEN;
}

void HealthMonitor::checkEngine(const QString& name, bool running, const QVariantMap& stats)
{
    QString reason;
    EngineHealth h = computeHealthFromStats(name, running, stats, reason);
    QMutexLocker lk(&m_mutex);
    EngineHealthRecord& r = m_records[name];
    EngineHealth prev = r.status;
    r.engineName = name;
    r.running = running;
    r.stats = stats;
    r.status = h;
    r.reason = reason;
    r.lastCheck = QDateTime::currentDateTimeUtc();
    if (h == EngineHealth::GREEN) {
        r.lastGreen = r.lastCheck;
        if (r.consecutiveFailures > 0 && prev == EngineHealth::RED) {
            lk.unlock();
            emit engineRecovered(name);
            emit logMessage("INFO", QString("[HealthMonitor] %1 RECOVERED").arg(name));
            lk.relock();
        }
        r.consecutiveFailures = 0;
    } else {
        r.consecutiveFailures++;
        if (h == EngineHealth::RED && prev != EngineHealth::RED) {
            lk.unlock();
            emit engineDegraded(name, reason);
            emit logMessage("WARN", QString("[HealthMonitor] %1 DEGRADED: %2").arg(name, reason));
            lk.relock();
        }
    }
}

void HealthMonitor::onCheckTimer()
{
    if (!m_running || !m_fw) return;
    runFullSelfTest();
}

#define CHK_FULL(getter, name) do { \
    auto* e = m_fw->getter(); \
    if (e) checkEngine(name, e->isRunning(), e->stats()); \
} while (0)

#define CHK_RUN(getter, name) do { \
    auto* e = m_fw->getter(); \
    if (e) checkEngine(name, e->isRunning(), QVariantMap()); \
} while (0)

#define CHK_STATS(getter, name) do { \
    auto* e = m_fw->getter(); \
    if (e) checkEngine(name, true, e->stats()); \
} while (0)

#define CHK_PRESENT(getter, name) do { \
    auto* e = m_fw->getter(); \
    if (e) checkEngine(name, true, QVariantMap()); \
} while (0)

void HealthMonitor::runFullSelfTest()
{
    if (!m_fw) return;
    qint64 startMs = QDateTime::currentMSecsSinceEpoch();

    CHK_RUN(idsEngine,             "IDSEngine");
    CHK_PRESENT(ebpfLoader,        "EBPFLoader");
    CHK_PRESENT(vpnDetector,       "VPNTorDetector");
    CHK_PRESENT(uebaEngine,        "UEBAEngine");
    CHK_RUN(edrEngine,             "EDREngine");
    CHK_PRESENT(dlpEngine,         "DLPEngine");
    CHK_PRESENT(antiVirus,         "AntiVirus");
    CHK_PRESENT(geoBlocker,        "GeoBlocker");
    CHK_PRESENT(ja4Fingerprinter,  "JA4Fingerprinter");
    CHK_PRESENT(encryptedTraffic,  "EncryptedTrafficAnalyst");
    CHK_STATS(dnsFirewall,         "DNSFirewall");
    CHK_FULL(beaconDetector,       "BeaconDetector");
    CHK_FULL(honeypot,             "HoneypotEngine");
    CHK_FULL(ztnaBroker,           "ZTNABroker");
    CHK_FULL(deceptionEngine,      "DeceptionEngine");
    CHK_FULL(sandbox,              "SandboxDetonator");
    CHK_FULL(deviceFingerprint,    "DeviceFingerprint");
    CHK_FULL(deviceController,     "DeviceController");
    CHK_FULL(postExploitLogger,    "PostExploitLogger");
    CHK_PRESENT(deviceScanner,     "DeviceScanner");
    CHK_PRESENT(soarEngine,        "SOAREngine");
    CHK_FULL(xdrEngine,            "XDREngine");
    CHK_RUN(ai,                    "AIOrchestrator");
    CHK_STATS(ollamaBridge,        "OllamaBridge");
    CHK_FULL(pentesterAgent,       "PenTesterAgent");
    CHK_RUN(redTeamHunter,         "RedTeamHunter");
    CHK_STATS(aiPentestDefense,    "AIPentestDefense");
    CHK_FULL(aiCodeContextAnalyzer,"AICodeContextAnalyzer");
    CHK_FULL(polymorphicAnalyzer,  "PolymorphicAnalyzer");
    CHK_FULL(otProtocolParser,     "OTProtocolParser");
    CHK_FULL(memoryForensics,      "MemoryForensics");
    CHK_FULL(forensicTimeline,     "ForensicTimeline");
    CHK_FULL(yaraRuleManager,      "YARARuleManager");
    CHK_FULL(sigmaHunter,          "SigmaHunter");
    CHK_FULL(d3fendMapper,         "D3FENDMapper");
    CHK_FULL(darkwebMonitor,       "DarkwebMonitor");
    CHK_FULL(departmentManager,    "DepartmentManager");
    CHK_FULL(decompilerEngine,     "DecompilerEngine");
    CHK_FULL(inlineAnalysisBroker, "InlineAnalysisBroker");
    CHK_FULL(wafEngine,            "WAFEngine");
    CHK_FULL(containerSecurity,    "ContainerSecurity");
    CHK_FULL(emailDLP,             "EmailDLP");
    CHK_RUN(commanderAutoFix,      "CommanderAutoFix");

    // NOTE: checkEngine() locks m_mutex internally. We must NOT hold m_mutex
    // here, or we self-deadlock on the non-recursive QMutex (this froze the
    // main-thread event loop, which is why the API never accepted connections).
    if (m_fw->idaEngine())        checkEngine("IDAEngine",        true, m_fw->idaEngine()->stats());
    if (m_fw->mlTrainer())        checkEngine("MLTrainer",        m_fw->mlTrainer()->isRunning(), m_fw->mlTrainer()->stats());
    if (m_fw->cloudConnector())   checkEngine("CloudConnector",   m_fw->cloudConnector()->isRunning(), m_fw->cloudConnector()->stats());
    if (m_fw->signatureUpdater()) checkEngine("SignatureUpdater", true, QVariantMap());
    if (m_fw->apiServer())        checkEngine("APIServer",        true, QVariantMap());

    recomputeSummary();
    qint64 elapsed = QDateTime::currentMSecsSinceEpoch() - startMs;
    if (elapsed > 5000) {
        emit logMessage("WARN", QString("[HealthMonitor] full self-test took %1ms (slow!)").arg(elapsed));
    }
}

void HealthMonitor::recomputeSummary()
{
    QMutexLocker lk(&m_mutex);
    SystemHealthSummary s;
    s.totalEngines = m_records.size();
    s.computedAt = QDateTime::currentDateTimeUtc();
    for (auto it = m_records.constBegin(); it != m_records.constEnd(); ++it) {
        switch (it.value().status) {
            case EngineHealth::GREEN:   s.greenCount++; break;
            case EngineHealth::YELLOW:  s.yellowCount++; s.degradedEngines.append(it.key()); break;
            case EngineHealth::RED:     s.redCount++; s.degradedEngines.append(it.key()); break;
            case EngineHealth::UNKNOWN: s.unknownCount++; break;
        }
    }
    s.allSystemsGreen = (s.redCount == 0 && s.yellowCount == 0 && s.unknownCount == 0);
    if (s.redCount > 0) s.overallStatus = "RED";
    else if (s.yellowCount > 0) s.overallStatus = "YELLOW";
    else if (s.unknownCount > s.totalEngines / 4) s.overallStatus = "UNKNOWN";
    else s.overallStatus = "GREEN";
    bool changed = (m_summary.overallStatus != s.overallStatus);
    m_summary = s;
    if (changed) {
        lk.unlock();
        emit systemHealthChanged(s);
    }
}

EngineHealthRecord HealthMonitor::engineHealth(const QString& engineName) const
{
    QMutexLocker lk(&m_mutex);
    return m_records.value(engineName);
}

QList<EngineHealthRecord> HealthMonitor::allEngineHealth() const
{
    QMutexLocker lk(&m_mutex);
    return m_records.values();
}

SystemHealthSummary HealthMonitor::summary() const
{
    QMutexLocker lk(&m_mutex);
    return m_summary;
}

QVariantMap HealthMonitor::stats() const
{
    QMutexLocker lk(&m_mutex);
    QVariantMap m;
    m["total_engines"]   = m_records.size();
    m["green"]           = m_summary.greenCount;
    m["yellow"]          = m_summary.yellowCount;
    m["red"]             = m_summary.redCount;
    m["unknown"]         = m_summary.unknownCount;
    m["all_green"]       = m_summary.allSystemsGreen;
    m["overall_status"]  = m_summary.overallStatus;
    m["degraded_engines"]= m_summary.degradedEngines;
    m["check_interval_sec"] = m_intervalSec;
    return m;
}
