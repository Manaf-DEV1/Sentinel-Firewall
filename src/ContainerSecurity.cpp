// ============================================================================
//  SentinelFirewall v9.6
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================
#include "ContainerSecurity.h"
#include "FirewallEngine.h"
#include "AutoIsolation.h"
#include "ForensicTimeline.h"
#include "PostExploitLogger.h"
#include "XDREngine.h"

#include <QFile>
#include <QFileInfo>
#include <QMutexLocker>
#include <QUuid>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QJsonValue>
#include <QRegularExpression>


ContainerSecurity::ContainerSecurity(QObject* parent) : QObject(parent)
{
    m_pollTimer = new QTimer(this);
    connect(m_pollTimer, &QTimer::timeout, this, &ContainerSecurity::onPollTimer);

    m_trivyTimer = new QTimer(this);
    connect(m_trivyTimer, &QTimer::timeout, this, &ContainerSecurity::onTrivyTimer);

    m_trustedRegistries.insert("docker.io");
    m_trustedRegistries.insert("registry.k8s.io");
    m_trustedRegistries.insert("gcr.io");
    m_trustedRegistries.insert("quay.io");
    m_trustedRegistries.insert("mcr.microsoft.com");
}

ContainerSecurity::~ContainerSecurity() { stop(); }

void ContainerSecurity::setFirewallEngine(FirewallEngine* fw)        { m_fw = fw; }
void ContainerSecurity::setAutoIsolation(AutoIsolation* a)            { m_isolation = a; }
void ContainerSecurity::setForensicTimeline(ForensicTimeline* t)      { m_timeline = t; }
void ContainerSecurity::setPostExploitLogger(PostExploitLogger* p)    { m_postExploit = p; }
void ContainerSecurity::setXDREngine(XDREngine* x)                    { m_xdr = x; }

void ContainerSecurity::setFalcoLogPath(const QString& p)             { m_falcoLog = p; }
void ContainerSecurity::setPollIntervalSec(int s)                      { m_pollSec = s; }
void ContainerSecurity::setTrivyScanIntervalSec(int s)                 { m_trivyScanSec = s; }
void ContainerSecurity::setAutoQuarantineEnabled(bool on)              { m_autoQuarantine = on; }
void ContainerSecurity::addTrustedRegistry(const QString& r)           { m_trustedRegistries.insert(r); }
void ContainerSecurity::setMaxAllowedCriticalCVEs(int n)               { m_maxAllowedCriticalCVEs = n; }

bool ContainerSecurity::isFalcoAvailable() const     { return m_falcoOk; }
bool ContainerSecurity::isDockerAvailable() const    { return m_dockerOk; }
bool ContainerSecurity::isPodmanAvailable() const    { return m_podmanOk; }
bool ContainerSecurity::isTrivyAvailable() const     { return m_trivyOk; }
bool ContainerSecurity::isContainerdAvailable() const { return m_containerdOk; }
bool ContainerSecurity::isRunning() const            { return m_running; }
ContainerRuntime ContainerSecurity::detectedRuntime() const { return m_runtime; }


bool ContainerSecurity::probeFalco()
{
    QProcess p;
    p.start("falco", {"--version"});
    p.waitForFinished(2000);
    if (p.exitCode() == 0) return true;
    return QFile::exists(m_falcoLog);
}

bool ContainerSecurity::probeDocker()
{
    QProcess p;
    p.start("docker", {"--version"});
    p.waitForFinished(2000);
    if (p.exitCode() != 0) return false;
    QProcess p2;
    p2.start("docker", {"info", "--format", "{{.ServerVersion}}"});
    p2.waitForFinished(3000);
    return p2.exitCode() == 0 && !p2.readAllStandardOutput().trimmed().isEmpty();
}

bool ContainerSecurity::probePodman()
{
    QProcess p;
    p.start("podman", {"--version"});
    p.waitForFinished(2000);
    return p.exitCode() == 0;
}

bool ContainerSecurity::probeContainerd()
{
    QProcess p;
    p.start("ctr", {"--version"});
    p.waitForFinished(2000);
    return p.exitCode() == 0;
}

bool ContainerSecurity::probeTrivy()
{
    QProcess p;
    p.start("trivy", {"--version"});
    p.waitForFinished(3000);
    return p.exitCode() == 0;
}

QString ContainerSecurity::runtimeBinary() const
{
    if (m_dockerOk) return "docker";
    if (m_podmanOk) return "podman";
    return QString();
}


void ContainerSecurity::start()
{
    if (m_running) return;
    m_running = true;
    m_falcoOk = probeFalco();
    m_dockerOk = probeDocker();
    m_podmanOk = probePodman();
    m_containerdOk = probeContainerd();
    m_trivyOk = probeTrivy();

    if (m_dockerOk)           m_runtime = ContainerRuntime::DOCKER;
    else if (m_podmanOk)      m_runtime = ContainerRuntime::PODMAN;
    else if (m_containerdOk)  m_runtime = ContainerRuntime::CONTAINERD;
    else                       m_runtime = ContainerRuntime::UNKNOWN;

    m_pollTimer->start(m_pollSec * 1000);
    if (m_trivyOk) m_trivyTimer->start(m_trivyScanSec * 1000);
    if (m_dockerOk) startDockerEventStream();

    emit logMessage("INFO",
        QString("[Container] Started falco=%1 docker=%2 podman=%3 trivy=%4 runtime=%5 poll=%6s "
                "trivy_scan=%7s auto_quarantine=%8")
            .arg(m_falcoOk ? "yes" : "no")
            .arg(m_dockerOk ? "yes" : "no")
            .arg(m_podmanOk ? "yes" : "no")
            .arg(m_trivyOk ? "yes" : "no")
            .arg(m_runtime == ContainerRuntime::DOCKER ? "docker" :
                 m_runtime == ContainerRuntime::PODMAN ? "podman" :
                 m_runtime == ContainerRuntime::CONTAINERD ? "containerd" : "none")
            .arg(m_pollSec).arg(m_trivyScanSec)
            .arg(m_autoQuarantine ? "yes" : "no"));

    if (!m_falcoOk) {
        emit logMessage("WARN",
            "[Container] Falco not running. Install via: curl -s https://falco.org/install | sh");
    }
    if (!m_trivyOk) {
        emit logMessage("WARN",
            "[Container] Trivy not installed. Install via: apt install trivy (image CVE scans disabled)");
    }
    QTimer::singleShot(20000, this, &ContainerSecurity::onPollTimer);
    if (m_trivyOk) QTimer::singleShot(60000, this, &ContainerSecurity::onTrivyTimer);
}

void ContainerSecurity::stop()
{
    m_running = false;
    if (m_pollTimer)  m_pollTimer->stop();
    if (m_trivyTimer) m_trivyTimer->stop();
    if (m_dockerEventsProc) {
        m_dockerEventsProc->kill();
        m_dockerEventsProc->waitForFinished(1000);
        m_dockerEventsProc->deleteLater();
        m_dockerEventsProc = nullptr;
    }
}


void ContainerSecurity::startDockerEventStream()
{
    if (m_dockerEventsProc) return;
    m_dockerEventsProc = new QProcess(this);
    connect(m_dockerEventsProc, &QProcess::readyReadStandardOutput,
            this, &ContainerSecurity::onDockerEventOutput);
    m_dockerEventsProc->start("docker", {"events", "--format", "{{json .}}"});
    if (!m_dockerEventsProc->waitForStarted(2000)) {
        emit logMessage("WARN", "[Container] Could not start 'docker events' stream");
        m_dockerEventsProc->deleteLater();
        m_dockerEventsProc = nullptr;
        return;
    }
    emit logMessage("INFO", "[Container] Docker event stream active");
}

void ContainerSecurity::onDockerEventOutput()
{
    if (!m_dockerEventsProc) return;
    while (m_dockerEventsProc->canReadLine()) {
        QByteArray line = m_dockerEventsProc->readLine();
        QJsonDocument doc = QJsonDocument::fromJson(line);
        if (!doc.isObject()) continue;
        QJsonObject o = doc.object();
        QString type = o.value("Type").toString();
        QString action = o.value("Action").toString();
        QString actorId = o.value("Actor").toObject().value("ID").toString().left(12);
        QJsonObject attrs = o.value("Actor").toObject().value("Attributes").toObject();
        QString name = attrs.value("name").toString();
        QString image = attrs.value("image").toString();

        if (type == "container" && (action == "start" || action == "create")) {
            QTimer::singleShot(1000, this, &ContainerSecurity::scanRunningContainers);
        }
        if (type == "container" && action == "destroy") {
            QMutexLocker lk(&m_mutex);
            m_inventory.remove(actorId);
            m_lastSeenDigests.remove(actorId);
        }

        ContainerEvent e;
        e.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
        e.timestamp = QDateTime::currentDateTimeUtc();
        e.rule = QString("docker_event_%1").arg(action);
        e.severity = (action == "kill" || action == "destroy" || action == "die") ? "MEDIUM" : "INFO";
        e.message = QString("docker %1 %2 (image=%3 name=%4)").arg(type, action, image, name);
        e.containerId = actorId;
        e.containerName = name;
        e.image = image;

        {
            QMutexLocker lk(&m_mutex);
            m_events.append(e);
            while (m_events.size() > 2000) m_events.removeFirst();
            m_eventsTotal++;
        }
        emit newEvent(e);
    }
}


void ContainerSecurity::parseFalcoLog()
{
    QFile f(m_falcoLog);
    if (!f.open(QFile::ReadOnly | QFile::Text)) return;
    f.seek(qMin(m_lastFalcoOffset, f.size()));
    int parsed = 0;
    while (!f.atEnd() && parsed < 200) {
        QString line = QString::fromUtf8(f.readLine()).trimmed();
        if (line.isEmpty()) continue;
        QJsonDocument doc = QJsonDocument::fromJson(line.toUtf8());
        if (!doc.isObject()) continue;
        QJsonObject o = doc.object();
        ContainerEvent e;
        e.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
        e.timestamp = QDateTime::fromString(o.value("time").toString(), Qt::ISODate);
        if (!e.timestamp.isValid()) e.timestamp = QDateTime::currentDateTimeUtc();
        e.rule = o.value("rule").toString();
        e.severity = o.value("priority").toString().toUpper();
        e.message = o.value("output").toString();
        QJsonObject fields = o.value("output_fields").toObject();
        e.containerName = fields.value("container.name").toString();
        e.containerId = fields.value("container.id").toString();
        e.podName = fields.value("k8s.pod.name").toString();
        e.namespace_ = fields.value("k8s.ns.name").toString();
        e.image = fields.value("container.image.repository").toString();

        processFalcoEvent(e);

        {
            QMutexLocker lk(&m_mutex);
            m_events.append(e);
            while (m_events.size() > 2000) m_events.removeFirst();
            m_eventsTotal++;
            if (parseSeverity(e.severity) >= ContainerThreatLevel::HIGH) m_criticalEventsTotal++;
        }

        emit newEvent(e);

        ContainerThreatLevel lvl = parseSeverity(e.severity);
        if (lvl >= ContainerThreatLevel::HIGH) {
            emit criticalThreat(e);
            emit logMessage("CRIT",
                QString("[Container] %1 - container=%2 ns=%3 rule='%4'")
                    .arg(e.severity, e.containerName, e.namespace_, e.rule));
            recordToTimeline(e);
            reportToPostExploit(e);
            forwardToXDR(e);
            if (m_autoQuarantine && lvl == ContainerThreatLevel::CRITICAL) {
                considerAutoResponse(e);
            }
        }
        parsed++;
    }
    m_lastFalcoOffset = f.pos();
    f.close();
}


void ContainerSecurity::processFalcoEvent(ContainerEvent& e)
{
    QString ruleLower = e.rule.toLower();
    if (ruleLower.contains("shell"))               e.mitreTechniques << "T1059";
    if (ruleLower.contains("priv esc"))            e.mitreTechniques << "T1611";
    if (ruleLower.contains("write"))               e.mitreTechniques << "T1565";
    if (ruleLower.contains("network"))             e.mitreTechniques << "T1090";
    if (ruleLower.contains("exec"))                e.mitreTechniques << "T1611";
    if (ruleLower.contains("crypto") || ruleLower.contains("miner"))
                                                    e.mitreTechniques << "T1496";
    if (ruleLower.contains("sensitive") || ruleLower.contains("secret"))
                                                    e.mitreTechniques << "T1552";
    if (ruleLower.contains("symlink"))             e.mitreTechniques << "T1547";
}


void ContainerSecurity::scanRunningContainers()
{
    QString bin = runtimeBinary();
    if (bin.isEmpty()) return;

    QProcess p;
    p.start(bin, {"ps", "--no-trunc", "--format",
        "{{.ID}}||{{.Names}}||{{.Image}}||{{.State}}||{{.Status}}||{{.Ports}}||{{.RunningFor}}"});
    p.waitForFinished(5000);
    QStringList lines = QString::fromUtf8(p.readAllStandardOutput()).split('\n', Qt::SkipEmptyParts);

    QHash<QString, ContainerInfo> newInventory;
    QStringList vulnerable;

    for (const QString& line : lines) {
        QStringList parts = line.split("||");
        if (parts.size() < 6) continue;
        ContainerInfo c;
        c.containerId = parts[0].left(12);
        c.name = parts[1];
        c.image = parts[2];
        c.state = parts[3];
        c.exposedPorts = parts[5].split(',', Qt::SkipEmptyParts);
        c.detectedAt = QDateTime::currentDateTimeUtc();

        QProcess inspect;
        inspect.start(bin, {"inspect", c.containerId});
        inspect.waitForFinished(3000);
        QJsonDocument idoc = QJsonDocument::fromJson(inspect.readAllStandardOutput());
        if (idoc.isArray() && !idoc.array().isEmpty()) {
            QJsonObject obj = idoc.array()[0].toObject();
            QJsonObject hostCfg = obj.value("HostConfig").toObject();
            QJsonObject config = obj.value("Config").toObject();

            c.isPrivileged   = hostCfg.value("Privileged").toBool();
            c.hasHostNetwork = hostCfg.value("NetworkMode").toString() == "host";
            c.hasHostPid     = hostCfg.value("PidMode").toString() == "host";
            c.hasHostIpc     = hostCfg.value("IpcMode").toString() == "host";
            c.runtimeUser    = config.value("User").toString();
            if (c.runtimeUser.isEmpty() || c.runtimeUser == "0" || c.runtimeUser == "root") {
                c.runningAsRoot = true;
            }

            QJsonArray binds = hostCfg.value("Binds").toArray();
            for (const QJsonValue& b : binds) {
                QString bind = b.toString();
                c.mountedHostPaths.append(bind);
                if (bind.contains("/var/run/docker.sock")) c.mountsDockerSocket = true;
            }
            QJsonArray mounts = obj.value("Mounts").toArray();
            for (const QJsonValue& mv : mounts) {
                QString src = mv.toObject().value("Source").toString();
                if (src == "/var/run/docker.sock") c.mountsDockerSocket = true;
                if (src.startsWith("/etc") || src == "/" || src.startsWith("/root")) {
                    if (!c.mountedHostPaths.contains(src)) c.mountedHostPaths.append(src);
                }
            }

            QJsonArray caps = hostCfg.value("CapAdd").toArray();
            for (const QJsonValue& cap : caps) c.capabilities.append(cap.toString());

            c.imageDigest = obj.value("Image").toString();

            QString startedStr = obj.value("State").toObject().value("StartedAt").toString();
            c.startedAt = QDateTime::fromString(startedStr, Qt::ISODate);
        }

        if (c.image.contains(":latest") || !c.image.contains(":")) {
            c.usingLatestTag = true;
        }
        QString reg;
        if (c.image.contains("/")) reg = c.image.section('/', 0, 0);
        if (reg.contains(".") || reg.contains(":")) {
            if (!m_trustedRegistries.contains(reg)) c.fromUntrustedRegistry = true;
        }

        QMutexLocker lk(&m_mutex);
        if (m_scanResults.contains(c.image)) {
            const ImageScanResult& r = m_scanResults[c.image];
            c.cveCriticalCount = r.criticalVulns;
            c.cveHighCount = r.highVulns;
        }
        lk.unlock();

        computeContainerRisk(c);
        newInventory[c.containerId] = c;

        if (c.threatLevel >= ContainerThreatLevel::HIGH) {
            vulnerable.append(QString("%1 (%2): %3 [%4]")
                .arg(c.image, c.name, c.riskFactors.join(", "),
                     threatLevelString(c.threatLevel)));
        }
    }

    QMutexLocker lk(&m_mutex);
    QHash<QString, ContainerInfo> oldInv = m_inventory;
    m_inventory = newInventory;
    m_containersInventoried = newInventory.size();
    m_vulnerableImagesCache = vulnerable;
    lk.unlock();

    for (auto it = newInventory.constBegin(); it != newInventory.constEnd(); ++it) {
        if (!oldInv.contains(it.key())) {
            emit containerDiscovered(it.value());
            if (it.value().threatLevel >= ContainerThreatLevel::HIGH) {
                emit containerHighRisk(it.value());
                emit logMessage("WARN",
                    QString("[Container] High-risk container: %1 image=%2 risk_score=%3 factors=%4")
                        .arg(it.value().name, it.value().image)
                        .arg(it.value().riskScore)
                        .arg(it.value().riskFactors.join(", ")));
            }
        }
    }
}


void ContainerSecurity::computeContainerRisk(ContainerInfo& c)
{
    int score = 0;
    c.riskFactors.clear();

    if (c.isPrivileged)         { score += 25; c.riskFactors.append("privileged"); }
    if (c.hasHostNetwork)       { score += 15; c.riskFactors.append("host_network"); }
    if (c.hasHostPid)           { score += 15; c.riskFactors.append("host_pid"); }
    if (c.hasHostIpc)           { score += 10; c.riskFactors.append("host_ipc"); }
    if (c.mountsDockerSocket)   { score += 30; c.riskFactors.append("docker_socket_mount"); }
    if (c.runningAsRoot)        { score += 10; c.riskFactors.append("root_user"); }
    if (c.usingLatestTag)       { score += 5;  c.riskFactors.append("latest_tag"); }
    if (c.fromUntrustedRegistry){ score += 15; c.riskFactors.append("untrusted_registry"); }

    for (const QString& cap : c.capabilities) {
        if (cap == "ALL" || cap == "SYS_ADMIN" || cap == "NET_ADMIN" ||
            cap == "SYS_PTRACE" || cap == "DAC_OVERRIDE") {
            score += 10;
            c.riskFactors.append("dangerous_cap:" + cap);
        }
    }

    for (const QString& mount : c.mountedHostPaths) {
        if (mount.startsWith("/etc:") || mount.startsWith("/root:") || mount.startsWith("/home:")) {
            score += 10;
            c.riskFactors.append("sensitive_mount:" + mount.split(":")[0]);
        }
        if (mount.startsWith("/:") || mount.startsWith("/ ")) {
            score += 25;
            c.riskFactors.append("root_filesystem_mount");
        }
    }

    if (c.cveCriticalCount > m_maxAllowedCriticalCVEs) {
        score += 5 + (c.cveCriticalCount * 3);
        c.riskFactors.append(QString("%1_critical_cves").arg(c.cveCriticalCount));
    }
    if (c.cveHighCount > 5) {
        score += c.cveHighCount;
        c.riskFactors.append(QString("%1_high_cves").arg(c.cveHighCount));
    }

    c.riskScore = qMin(100, score);
    if      (c.riskScore >= 70) c.threatLevel = ContainerThreatLevel::CRITICAL;
    else if (c.riskScore >= 50) c.threatLevel = ContainerThreatLevel::HIGH;
    else if (c.riskScore >= 25) c.threatLevel = ContainerThreatLevel::MEDIUM;
    else if (c.riskScore >= 10) c.threatLevel = ContainerThreatLevel::LOW;
    else                          c.threatLevel = ContainerThreatLevel::BENIGN;
}


void ContainerSecurity::detectContainerDrift()
{
    QString bin = runtimeBinary();
    if (bin.isEmpty()) return;
    QMutexLocker lk(&m_mutex);
    QHash<QString, ContainerInfo> snapshot = m_inventory;
    lk.unlock();

    for (auto it = snapshot.constBegin(); it != snapshot.constEnd(); ++it) {
        const QString& cid = it.key();
        QProcess p;
        p.start(bin, {"diff", cid});
        p.waitForFinished(3000);
        QStringList diff = QString::fromUtf8(p.readAllStandardOutput())
                            .split('\n', Qt::SkipEmptyParts);
        if (diff.size() > 10) {
            int suspicious = 0;
            QStringList suspiciousChanges;
            for (const QString& line : diff) {
                if (line.startsWith("C /etc/passwd") || line.startsWith("C /etc/shadow") ||
                    line.startsWith("C /etc/sudoers") || line.contains("/.ssh/") ||
                    line.contains("/cron.") || line.startsWith("A /tmp/") ||
                    line.contains("/.bash_history") || line.endsWith(".sh") ||
                    line.contains("/var/spool/cron")) {
                    suspicious++;
                    suspiciousChanges.append(line.left(80));
                }
            }
            if (suspicious >= 2) {
                m_driftDetections++;
                emit driftDetected(cid, suspiciousChanges.join("; "));
                emit logMessage("WARN",
                    QString("[Container] Drift detected in %1: %2 suspicious changes - %3")
                        .arg(it.value().name).arg(suspicious)
                        .arg(suspiciousChanges.join(" | ")));

                ContainerEvent e;
                e.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
                e.rule = "container_drift";
                e.severity = "HIGH";
                e.message = QString("Container modified: %1 suspicious changes").arg(suspicious);
                e.containerName = it.value().name;
                e.containerId = cid;
                e.image = it.value().image;
                e.mitreTechniques << "T1565";
                e.timestamp = QDateTime::currentDateTimeUtc();
                {
                    QMutexLocker lk2(&m_mutex);
                    m_events.append(e);
                    m_eventsTotal++;
                    m_criticalEventsTotal++;
                }
                emit newEvent(e);
                emit criticalThreat(e);
                recordToTimeline(e);
                forwardToXDR(e);
            }
        }
    }
}


void ContainerSecurity::runTrivyScans()
{
    if (!m_trivyOk) return;
    QSet<QString> imagesToScan;
    {
        QMutexLocker lk(&m_mutex);
        for (const auto& c : m_inventory) imagesToScan.insert(c.image);
    }
    for (const QString& image : imagesToScan) {
        QProcess p;
        p.start("trivy", {"image", "--quiet", "--format", "json", "--severity",
                          "CRITICAL,HIGH,MEDIUM", "--timeout", "60s", image});
        p.waitForFinished(90000);
        if (p.exitCode() != 0) {
            ImageScanResult r;
            r.image = image;
            r.scanSucceeded = false;
            r.scanError = QString::fromUtf8(p.readAllStandardError()).left(200);
            r.scannedAt = QDateTime::currentDateTimeUtc();
            QMutexLocker lk(&m_mutex);
            m_scanResults[image] = r;
            continue;
        }
        QJsonDocument doc = QJsonDocument::fromJson(p.readAllStandardOutput());
        if (!doc.isObject()) continue;
        QJsonObject root = doc.object();
        QJsonArray results = root.value("Results").toArray();
        ImageScanResult r;
        r.image = image;
        r.scanSucceeded = true;
        r.scannedAt = QDateTime::currentDateTimeUtc();
        for (const QJsonValue& rv : results) {
            QJsonObject ro = rv.toObject();
            QJsonArray vulns = ro.value("Vulnerabilities").toArray();
            for (const QJsonValue& vv : vulns) {
                QJsonObject vo = vv.toObject();
                ImageVulnerability iv;
                iv.cve = vo.value("VulnerabilityID").toString();
                iv.severity = vo.value("Severity").toString();
                iv.packageName = vo.value("PkgName").toString();
                iv.installedVersion = vo.value("InstalledVersion").toString();
                iv.fixedVersion = vo.value("FixedVersion").toString();
                iv.description = vo.value("Description").toString().left(200);
                iv.cvssScore = vo.value("CVSS").toObject()
                    .value("nvd").toObject().value("V3Score").toDouble();
                r.totalVulns++;
                if      (iv.severity == "CRITICAL") r.criticalVulns++;
                else if (iv.severity == "HIGH")     r.highVulns++;
                else if (iv.severity == "MEDIUM")   r.mediumVulns++;
                else                                  r.lowVulns++;
                if (r.topVulns.size() < 25) r.topVulns.append(iv);
            }
        }
        {
            QMutexLocker lk(&m_mutex);
            m_scanResults[image] = r;
            m_imagesScanned++;
        }
        emit imageScanned(r);
        if (r.criticalVulns > 0) {
            emit logMessage("WARN",
                QString("[Container] Image %1 has %2 CRITICAL, %3 HIGH CVEs")
                    .arg(image).arg(r.criticalVulns).arg(r.highVulns));
        }
    }
}


bool ContainerSecurity::scanImageNow(const QString& image)
{
    if (!m_trivyOk) return false;
    QProcess p;
    p.start("trivy", {"image", "--quiet", "--format", "json", "--severity",
                      "CRITICAL,HIGH", "--timeout", "60s", image});
    p.waitForFinished(90000);
    if (p.exitCode() != 0) return false;
    QJsonDocument doc = QJsonDocument::fromJson(p.readAllStandardOutput());
    if (!doc.isObject()) return false;
    return true;
}


bool ContainerSecurity::quarantineContainer(const QString& containerId,
                                              ContainerAction action,
                                              const QString& reason)
{
    QString bin = runtimeBinary();
    if (bin.isEmpty()) return false;
    QString actStr;
    bool ok = false;
    switch (action) {
        case ContainerAction::QUARANTINE_NETWORK: {
            QProcess p;
            p.start(bin, {"network", "disconnect", "bridge", containerId});
            p.waitForFinished(3000);
            ok = (p.exitCode() == 0);
            actStr = "network_disconnect";
            break;
        }
        case ContainerAction::PAUSE: {
            QProcess p;
            p.start(bin, {"pause", containerId});
            p.waitForFinished(3000);
            ok = (p.exitCode() == 0);
            actStr = "pause";
            break;
        }
        case ContainerAction::STOP: {
            QProcess p;
            p.start(bin, {"stop", "-t", "5", containerId});
            p.waitForFinished(10000);
            ok = (p.exitCode() == 0);
            actStr = "stop";
            break;
        }
        case ContainerAction::KILL: {
            QProcess p;
            p.start(bin, {"kill", containerId});
            p.waitForFinished(3000);
            ok = (p.exitCode() == 0);
            actStr = "kill";
            break;
        }
        default:
            actStr = "alert_only";
            ok = true;
    }
    if (ok) {
        QMutexLocker lk(&m_mutex);
        m_quarantined[containerId] = actStr + ": " + reason;
        m_autoQuarantinesApplied++;
        lk.unlock();
        emit containerQuarantined(containerId, actStr, reason);
        emit logMessage("CRIT",
            QString("[Container] QUARANTINED %1 action=%2 reason='%3'")
                .arg(containerId, actStr, reason));
    }
    return ok;
}


bool ContainerSecurity::releaseQuarantine(const QString& containerId)
{
    QString bin = runtimeBinary();
    if (bin.isEmpty()) return false;
    QProcess p;
    p.start(bin, {"unpause", containerId});
    p.waitForFinished(3000);
    QProcess p2;
    p2.start(bin, {"network", "connect", "bridge", containerId});
    p2.waitForFinished(3000);
    QMutexLocker lk(&m_mutex);
    m_quarantined.remove(containerId);
    return true;
}


void ContainerSecurity::considerAutoResponse(const ContainerEvent& e)
{
    if (e.containerId.isEmpty()) return;
    ContainerAction action = ContainerAction::PAUSE;
    QString rl = e.rule.toLower();
    if (rl.contains("crypto") || rl.contains("miner") || rl.contains("ransom")) {
        action = ContainerAction::KILL;
    } else if (rl.contains("priv") || rl.contains("escape")) {
        action = ContainerAction::STOP;
    }
    if (action != ContainerAction::NONE) {
        quarantineContainer(e.containerId, action,
            QString("Falco %1 rule fired").arg(e.rule));
    }
}


void ContainerSecurity::recordToTimeline(const ContainerEvent& e)
{
    if (!m_timeline) return;
    QHash<QString, QString> meta;
    meta["rule"]       = e.rule;
    meta["container"]  = e.containerName;
    meta["container_id"] = e.containerId;
    meta["image"]      = e.image;
    meta["namespace"]  = e.namespace_;
    meta["pod"]        = e.podName;
    QString sev = (e.severity == "CRITICAL" || e.severity == "EMERGENCY" ||
                   e.severity == "ALERT") ? "CRITICAL" :
                  (e.severity == "ERROR" || e.severity == "WARNING" ||
                   e.severity == "HIGH") ? "HIGH" : "MEDIUM";
    m_timeline->recordEvent("ContainerSecurity", "falco_event",
        sev,
        e.containerName.isEmpty() ? e.containerId : e.containerName,
        e.image, e.message, meta);
}


void ContainerSecurity::reportToPostExploit(const ContainerEvent& e)
{
    if (!m_postExploit) return;
    PostExploitFinding f;
    f.id = e.id;
    f.title = QString("Container threat: %1 in %2").arg(e.rule, e.containerName);
    f.severity = (e.severity == "CRITICAL" || e.severity == "EMERGENCY") ? "CRITICAL" : "HIGH";
    f.phase = "Container Runtime";
    f.affectedComponent = QString("container=%1 image=%2 namespace=%3 pod=%4")
        .arg(e.containerName, e.image, e.namespace_, e.podName);
    f.attackChain = e.message;
    f.postExploitProof = QString("MITRE techniques: %1").arg(e.mitreTechniques.join(", "));
    f.recommendedFix = "Consider quarantine/kill container; investigate image provenance; "
                       "review pod security policy";
    f.discoveredAt = e.timestamp;
    m_postExploit->recordFinding(f);
}


void ContainerSecurity::forwardToXDR(const ContainerEvent& e)
{
    if (!m_xdr) return;
    XDREvent x;
    x.id = e.id;
    x.sourceEngine = "ContainerSecurity";
    x.eventType    = "container_threat";
    x.severity     = (e.severity == "CRITICAL" || e.severity == "EMERGENCY") ? "CRITICAL" :
                     (e.severity == "ERROR" || e.severity == "HIGH") ? "HIGH" : "MEDIUM";
    x.hostname     = e.containerName.isEmpty() ? e.containerId : e.containerName;
    x.processName  = e.image;
    x.mitreTactics    = QStringList() << "Execution" << "Defense Evasion";
    x.mitreTechniques = e.mitreTechniques;
    if (x.mitreTechniques.isEmpty()) x.mitreTechniques << "T1611";
    x.phase = KillChainPhase::EXECUTION;
    x.description = QString("[%1] %2").arg(e.rule, e.message);
    x.ts = e.timestamp;
    m_xdr->ingestStructuredEvent(x);
}


ContainerThreatLevel ContainerSecurity::parseSeverity(const QString& s) const
{
    QString u = s.toUpper();
    if (u == "CRITICAL" || u == "EMERGENCY" || u == "ALERT")  return ContainerThreatLevel::CRITICAL;
    if (u == "HIGH" || u == "ERROR")                            return ContainerThreatLevel::HIGH;
    if (u == "MEDIUM" || u == "WARNING")                        return ContainerThreatLevel::MEDIUM;
    if (u == "LOW" || u == "NOTICE")                            return ContainerThreatLevel::LOW;
    return ContainerThreatLevel::BENIGN;
}

QString ContainerSecurity::threatLevelString(ContainerThreatLevel t) const
{
    switch (t) {
        case ContainerThreatLevel::CRITICAL: return "CRITICAL";
        case ContainerThreatLevel::HIGH:     return "HIGH";
        case ContainerThreatLevel::MEDIUM:   return "MEDIUM";
        case ContainerThreatLevel::LOW:      return "LOW";
        default:                              return "BENIGN";
    }
}


void ContainerSecurity::onPollTimer()
{
    if (!m_running) return;
    if (QFile::exists(m_falcoLog)) parseFalcoLog();
    scanRunningContainers();
    static int driftEvery = 0;
    if (++driftEvery % 3 == 0) detectContainerDrift();
}

void ContainerSecurity::onTrivyTimer()
{
    if (!m_running) return;
    runTrivyScans();
}


QStringList ContainerSecurity::runningContainers() const
{
    QString bin = runtimeBinary();
    if (bin.isEmpty()) return {};
    QProcess p;
    p.start(bin, {"ps", "--format", "{{.Names}}"});
    p.waitForFinished(3000);
    return QString::fromUtf8(p.readAllStandardOutput()).split('\n', Qt::SkipEmptyParts);
}

QList<ContainerInfo> ContainerSecurity::containerInventory() const
{
    QMutexLocker lk(&m_mutex);
    return m_inventory.values();
}

QStringList ContainerSecurity::vulnerableImages() const
{
    QMutexLocker lk(&m_mutex);
    return m_vulnerableImagesCache;
}

ImageScanResult ContainerSecurity::imageVulnerabilities(const QString& image) const
{
    QMutexLocker lk(&m_mutex);
    return m_scanResults.value(image);
}

QList<ContainerEvent> ContainerSecurity::recentEvents(int limit) const
{
    QMutexLocker lk(&m_mutex);
    if (m_events.size() <= limit) return m_events;
    return m_events.mid(m_events.size() - limit);
}

QList<ContainerInfo> ContainerSecurity::highRiskContainers() const
{
    QMutexLocker lk(&m_mutex);
    QList<ContainerInfo> out;
    for (const auto& c : m_inventory) {
        if (c.threatLevel >= ContainerThreatLevel::HIGH) out.append(c);
    }
    return out;
}


QString ContainerSecurity::resolveContainerToHost(const QString& containerId) const
{
    QString bin = runtimeBinary();
    if (bin.isEmpty()) return QString();
    QProcess p;
    p.start(bin, {"inspect", "--format", "{{.NetworkSettings.IPAddress}}", containerId});
    p.waitForFinished(3000);
    return QString::fromUtf8(p.readAllStandardOutput()).trimmed();
}


QVariantMap ContainerSecurity::stats() const
{
    QMutexLocker lk(&m_mutex);
    QVariantMap m;
    m["events_total"]            = (qulonglong)m_eventsTotal;
    m["critical_events"]         = (qulonglong)m_criticalEventsTotal;
    m["containers_inventoried"]  = (qulonglong)m_containersInventoried;
    m["images_scanned"]          = (qulonglong)m_imagesScanned;
    m["auto_quarantines"]        = (qulonglong)m_autoQuarantinesApplied;
    m["drift_detections"]        = (qulonglong)m_driftDetections;
    m["falco_available"]         = m_falcoOk;
    m["docker_available"]        = m_dockerOk;
    m["podman_available"]        = m_podmanOk;
    m["trivy_available"]         = m_trivyOk;
    m["containerd_available"]    = m_containerdOk;
    m["runtime"] = m_runtime == ContainerRuntime::DOCKER ? "docker" :
                   m_runtime == ContainerRuntime::PODMAN ? "podman" :
                   m_runtime == ContainerRuntime::CONTAINERD ? "containerd" : "none";
    m["active_containers"]       = m_inventory.size();
    m["quarantined"]             = m_quarantined.size();
    m["vulnerable_count"]        = m_vulnerableImagesCache.size();
    m["scan_results_cached"]     = m_scanResults.size();
    m["auto_quarantine_enabled"] = m_autoQuarantine;
    return m;
}
