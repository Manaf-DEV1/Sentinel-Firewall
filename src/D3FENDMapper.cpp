// ============================================================================
//  SentinelFirewall v9.16
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================
#include "D3FENDMapper.h"
#include "FirewallEngine.h"
#include "ForensicTimeline.h"
#include "PostExploitLogger.h"

#include <QMutexLocker>
#include <QSet>
#include <QFile>
#include <QFileInfo>
#include <QDir>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QJsonValue>
#include <QTextStream>


D3FENDMapper::D3FENDMapper(QObject* parent) : QObject(parent)
{
    loadDefaultMapping();
}


D3FENDMapper::~D3FENDMapper() { stop(); }

void D3FENDMapper::setFirewallEngine(FirewallEngine* fw)        { m_fw = fw; }
void D3FENDMapper::setForensicTimeline(ForensicTimeline* t)      { m_timeline = t; }
void D3FENDMapper::setPostExploitLogger(PostExploitLogger* p)    { m_postExploit = p; }
void D3FENDMapper::setPersistencePath(const QString& p)          { m_persistencePath = p; }
void D3FENDMapper::setKnowledgeGraphPath(const QString& p)       { m_knowledgeGraphPath = p; }

bool D3FENDMapper::isRunning() const                              { return m_running; }


QString D3FENDMapper::d3fendTacticToString(DefendTactic t) const
{
    switch (t) {
        case DefendTactic::HARDEN:   return "Harden";
        case DefendTactic::DETECT:   return "Detect";
        case DefendTactic::ISOLATE:  return "Isolate";
        case DefendTactic::DECEIVE:  return "Deceive";
        case DefendTactic::EVICT:    return "Evict";
        case DefendTactic::RESTORE:  return "Restore";
        case DefendTactic::MODEL:    return "Model";
        default:                       return "Unknown";
    }
}


DefendTactic D3FENDMapper::stringToTactic(const QString& s) const
{
    QString u = s.toLower();
    if (u == "harden")   return DefendTactic::HARDEN;
    if (u == "detect")   return DefendTactic::DETECT;
    if (u == "isolate")  return DefendTactic::ISOLATE;
    if (u == "deceive")  return DefendTactic::DECEIVE;
    if (u == "evict" || u == "eviction") return DefendTactic::EVICT;
    if (u == "restore")  return DefendTactic::RESTORE;
    if (u == "model")    return DefendTactic::MODEL;
    return DefendTactic::UNKNOWN_TACTIC;
}


QString D3FENDMapper::tacticForD3fendId(const QString& d3fendId) const
{
    if (m_d3fendById.contains(d3fendId)) return d3fendTacticToString(m_d3fendById[d3fendId].tactic);
    return "Unknown";
}


void D3FENDMapper::loadDefaultMapping()
{
    auto add = [this](const QString& attack, const QString& d3id, const QString& d3name,
                      DefendTactic tactic, const QString& desc, const QString& engines) {
        D3FENDCountermeasure c;
        c.id = d3id;
        c.name = d3name;
        c.tactic = d3fendTacticToString(tactic);
        c.description = desc;
        c.sentinelEngineThatProvides = engines;
        m_attackToD3fend[attack].append(c);

        if (!m_d3fendById.contains(d3id)) {
            DefendTechnique dt;
            dt.id = d3id;
            dt.name = d3name;
            dt.tactic = tactic;
            dt.tacticStr = c.tactic;
            dt.description = desc;
            for (const QString& e : engines.split('+', Qt::SkipEmptyParts))
                dt.sentinelEngines.append(e.trimmed());
            dt.implementationStatus = "implemented";
            dt.coverageStrength = 75;
            dt.lastUpdated = QDateTime::currentDateTimeUtc();
            m_d3fendById[d3id] = dt;
            m_d3fendByTactic[tactic].append(d3id);
            for (const QString& e : dt.sentinelEngines) m_engineToD3fend[e].append(d3id);
        }
        if (!m_d3fendById[d3id].counteredAttackTechniques.contains(attack))
            m_d3fendById[d3id].counteredAttackTechniques.append(attack);
    };

    add("T1071", "D3-NTA", "Network Traffic Analysis", DefendTactic::DETECT,
        "Inspect inbound/outbound flows for C2 patterns", "BeaconDetector + JA4Fingerprinter");
    add("T1071", "D3-CCSA", "Client-server Payload Analysis", DefendTactic::DETECT,
        "Inspect L7 payload structure", "WAFEngine + IDSEngine");
    add("T1071.001", "D3-NTA", "Network Traffic Analysis", DefendTactic::DETECT,
        "Detect web protocol C2 channels", "BeaconDetector + IDSEngine + WAFEngine");
    add("T1071.004", "D3-DNSTA", "DNS Traffic Analysis", DefendTactic::DETECT,
        "Detect DNS tunneling and DGA domains", "DNSFirewall + BeaconDetector");

    add("T1059", "D3-PA", "Process Analysis", DefendTactic::DETECT,
        "Monitor process arguments and tree", "EDREngine + SigmaHunter");
    add("T1059", "D3-SCA", "Script Code Analysis", DefendTactic::DETECT,
        "Static and dynamic script analysis", "AntiVirus + SandboxDetonator");
    add("T1059.001", "D3-SCA", "Script Code Analysis", DefendTactic::DETECT,
        "PowerShell script logging and analysis", "WindowsDeviceAgent + SigmaHunter");
    add("T1059.003", "D3-PA", "Process Analysis", DefendTactic::DETECT,
        "Windows cmd / shell command analysis", "EDREngine + WindowsDeviceAgent");

    add("T1055", "D3-PSEP", "Process Self-Modification Protection", DefendTactic::HARDEN,
        "Block process injection at kernel level", "EDREngine");
    add("T1055", "D3-PSA", "Process Spawn Analysis", DefendTactic::DETECT,
        "Monitor parent-child process relationships", "EDREngine + ForensicTimeline");

    add("T1003", "D3-MFA", "Multi-factor Authentication", DefendTactic::HARDEN,
        "Require MFA for privileged operations", "ZTNABroker + NACController + DepartmentManager");
    add("T1003", "D3-CH", "Credential Hardening", DefendTactic::HARDEN,
        "Protect credential stores", "EDREngine");
    add("T1003.001", "D3-PSEP", "Process Self-Modification Protection", DefendTactic::HARDEN,
        "Block LSASS memory access", "EDREngine + MemoryForensics");

    add("T1547.001", "D3-RKM", "Registry Key Monitoring", DefendTactic::DETECT,
        "Watch persistence registry keys", "EDREngine + SigmaHunter");
    add("T1547", "D3-FBA", "File Binary Analysis", DefendTactic::DETECT,
        "Detect persistence binary placement", "DownloadInspector + IDAEngine");

    add("T1068", "D3-DEM", "Driver Enumeration Monitoring", DefendTactic::DETECT,
        "Detect BYOVD signed driver loads", "EDREngine + SigmaHunter");
    add("T1068", "D3-KBPI", "Kernel-based Process Isolation", DefendTactic::ISOLATE,
        "Sandbox kernel module loads", "EDREngine");

    add("T1027", "D3-FCA", "File Content Analysis", DefendTactic::DETECT,
        "Static analysis of obfuscated/encrypted files", "IDAEngine + PolymorphicAnalyzer");
    add("T1027", "D3-FE", "File Eviction", DefendTactic::EVICT,
        "Quarantine packed/encrypted suspicious files", "AntiVirus + SandboxDetonator + DownloadInspector");
    add("T1027.002", "D3-FCA", "File Content Analysis", DefendTactic::DETECT,
        "Detect packer signatures", "PolymorphicAnalyzer + IDAEngine");

    add("T1218", "D3-EAL", "Executable Allowlisting", DefendTactic::HARDEN,
        "Block LOLBins from running with network arguments", "RuleEngine + EDREngine");

    add("T1078", "D3-IBCA", "Inbound Connection Analysis", DefendTactic::DETECT,
        "Detect anomalous logon source", "UEBAEngine + GeoBlocker + DepartmentManager");
    add("T1078", "D3-AAA", "Account Action Analysis", DefendTactic::DETECT,
        "Audit account modifications", "UEBAEngine + ForensicTimeline + DepartmentManager");

    add("T1190", "D3-NTF", "Network Traffic Filtering", DefendTactic::ISOLATE,
        "Block exploit traffic at perimeter", "RuleEngine + IDSEngine");
    add("T1190", "D3-IAA", "Inbound Application Assertion", DefendTactic::DETECT,
        "Inspect inbound HTTP for exploit payloads", "WAFEngine");

    add("T1499", "D3-NI", "Network Isolation", DefendTactic::ISOLATE,
        "Rate-limit and source-block volumetric attacks", "EBPFLoader + RuleEngine + DeviceController");

    add("T1485", "D3-FRS", "File Replication Snapshot", DefendTactic::RESTORE,
        "Maintain restorable file snapshots", "DeceptionEngine + EDREngine");

    add("T1486", "D3-FE", "File Eviction", DefendTactic::EVICT,
        "Block ransomware encryption activity", "EDREngine + AntiVirus");
    add("T1486", "D3-PSEP", "Process Self-Modification Protection", DefendTactic::HARDEN,
        "Prevent ransomware process behavior", "EDREngine");

    add("T1098", "D3-AAA", "Account Action Analysis", DefendTactic::DETECT,
        "Audit account modifications", "UEBAEngine + ForensicTimeline + DepartmentManager");

    add("T1588.007", "D3-FCA", "File Content Analysis", DefendTactic::DETECT,
        "Detect AI tooling co-occurrence with malicious patterns", "AICodeContextAnalyzer + AIPentestDefense");

    add("T1110", "D3-AAA", "Account Action Analysis", DefendTactic::DETECT,
        "Detect brute-force authentication", "UEBAEngine + HoneypotEngine + ZTNABroker");
    add("T1110", "D3-MFA", "Multi-factor Authentication", DefendTactic::HARDEN,
        "Require MFA against credential stuffing", "ZTNABroker + DepartmentManager");

    add("T1566", "D3-MA", "Message Analysis", DefendTactic::DETECT,
        "Analyze inbound email for phishing", "EmailDLP + AntiVirus");
    add("T1566.001", "D3-FCA", "File Content Analysis", DefendTactic::DETECT,
        "Analyze email attachments", "DownloadInspector + AntiVirus + SandboxDetonator");

    add("T1041", "D3-NTA", "Network Traffic Analysis", DefendTactic::DETECT,
        "Detect data exfiltration in C2 channels", "BeaconDetector + DLPEngine");
    add("T1041", "D3-OTF", "Outbound Traffic Filtering", DefendTactic::ISOLATE,
        "Block outbound data exfiltration", "DLPEngine + RuleEngine");

    add("T1133", "D3-MFA", "Multi-factor Authentication", DefendTactic::HARDEN,
        "Require MFA for external remote services", "ZTNABroker + VPNTorDetector");
    add("T1133", "D3-IBCA", "Inbound Connection Analysis", DefendTactic::DETECT,
        "Monitor VPN and remote access connections", "VPNTorDetector + UEBAEngine");

    add("T1018", "D3-NTA", "Network Traffic Analysis", DefendTactic::DETECT,
        "Detect remote system discovery scans", "DeviceFingerprint + IDSEngine");
    add("T1046", "D3-NTA", "Network Traffic Analysis", DefendTactic::DETECT,
        "Detect network service scanning", "DeviceFingerprint + IDSEngine + HoneypotEngine");

    add("T1552", "D3-CH", "Credential Hardening", DefendTactic::HARDEN,
        "Protect credential files from access", "DeceptionEngine + EDREngine");
    add("T1552", "D3-DA", "Decoy Asset", DefendTactic::DECEIVE,
        "Plant fake credentials as tripwires", "DeceptionEngine");

    add("T1083", "D3-DA", "Decoy Asset", DefendTactic::DECEIVE,
        "Plant decoy files to detect discovery", "DeceptionEngine");
    add("T1083", "D3-PA", "Process Analysis", DefendTactic::DETECT,
        "Monitor file enumeration processes", "EDREngine");

    add("T1589", "D3-IRA", "Identity Risk Analysis", DefendTactic::DETECT,
        "Monitor for credential exposure on darkweb", "DarkwebMonitor");
    add("T1589.001", "D3-IRA", "Identity Risk Analysis", DefendTactic::DETECT,
        "Detect breached credential exposure", "DarkwebMonitor");
    add("T1589.002", "D3-IRA", "Identity Risk Analysis", DefendTactic::DETECT,
        "Detect email address exposure on darkweb", "DarkwebMonitor");
    add("T1593", "D3-IRA", "Identity Risk Analysis", DefendTactic::DETECT,
        "Monitor open-web sources for org mentions", "DarkwebMonitor");
    add("T1590", "D3-IRA", "Identity Risk Analysis", DefendTactic::DETECT,
        "Monitor for network information exposure", "DarkwebMonitor");

    add("T1610", "D3-PA", "Process Analysis", DefendTactic::DETECT,
        "Detect deployed-container escape", "ContainerSecurity");
    add("T1611", "D3-KBPI", "Kernel-based Process Isolation", DefendTactic::ISOLATE,
        "Prevent container escape via runtime hardening", "ContainerSecurity + EDREngine");

    add("T1530", "D3-OTF", "Outbound Traffic Filtering", DefendTactic::ISOLATE,
        "Block cloud storage exfiltration", "DLPEngine + CloudConnector");
    add("T1078.004", "D3-IBCA", "Inbound Connection Analysis", DefendTactic::DETECT,
        "Detect anomalous cloud account login", "CloudConnector + UEBAEngine");

    add("T1505", "D3-IAA", "Inbound Application Assertion", DefendTactic::DETECT,
        "Detect server-side web shell installation", "WAFEngine + EDREngine");
    add("T1505.003", "D3-FCA", "File Content Analysis", DefendTactic::DETECT,
        "Scan uploaded files for web shell patterns", "WAFEngine + DownloadInspector + AntiVirus");

    add("T1090", "D3-NTA", "Network Traffic Analysis", DefendTactic::DETECT,
        "Detect proxy / tunnel C2", "BeaconDetector + EncryptedTrafficAnalyst + VPNTorDetector");

    add("T1573", "D3-NTA", "Network Traffic Analysis", DefendTactic::DETECT,
        "Detect encrypted C2 channels", "EncryptedTrafficAnalyst + BeaconDetector + JA4Fingerprinter");
}


QList<D3FENDCountermeasure> D3FENDMapper::countermeasuresFor(const QString& tech) const
{
    QMutexLocker lk(&m_mutex);
    const_cast<D3FENDMapper*>(this)->m_lookupsPerformed++;
    QString base = tech;
    if (tech.contains(' ')) base = tech.section(' ', 0, 0);
    if (m_attackToD3fend.contains(base)) return m_attackToD3fend[base];
    int dotIdx = base.indexOf('.');
    if (dotIdx > 0) {
        QString parent = base.left(dotIdx);
        if (m_attackToD3fend.contains(parent)) return m_attackToD3fend[parent];
    }
    return {};
}


QList<D3FENDCountermeasure> D3FENDMapper::countermeasuresForAll(const QStringList& techniques) const
{
    QList<D3FENDCountermeasure> out;
    QSet<QString> seen;
    for (const QString& t : techniques) {
        for (const D3FENDCountermeasure& c : countermeasuresFor(t)) {
            if (!seen.contains(c.id)) { seen.insert(c.id); out.append(c); }
        }
    }
    return out;
}


QStringList D3FENDMapper::sentinelEnginesEngagedFor(const QStringList& techniques) const
{
    QSet<QString> engines;
    for (const D3FENDCountermeasure& c : countermeasuresForAll(techniques)) {
        for (const QString& e : c.sentinelEngineThatProvides.split('+', Qt::SkipEmptyParts))
            engines.insert(e.trimmed());
    }
    return engines.values();
}


QString D3FENDMapper::coverageReport(const QStringList& techniques) const
{
    QList<D3FENDCountermeasure> cms = countermeasuresForAll(techniques);
    QStringList enginesUsed = sentinelEnginesEngagedFor(techniques);
    return QString("Coverage: %1 ATT&CK techniques mapped to %2 D3FEND countermeasures, "
                     "%3 engines engaged: %4")
        .arg(techniques.size()).arg(cms.size()).arg(enginesUsed.size()).arg(enginesUsed.join(", "));
}


CoverageReport D3FENDMapper::detailedCoverageReport(const QStringList& techniques) const
{
    CoverageReport r;
    r.attackTechniquesQueried = techniques.size();
    r.generatedAt = QDateTime::currentDateTimeUtc();
    QSet<QString> coveredCms;
    QSet<QString> coveredEngines;
    QHash<QString, int> tacticCounts;
    for (const QString& t : techniques) {
        QList<D3FENDCountermeasure> cms = countermeasuresFor(t);
        if (cms.isEmpty()) {
            r.uncoveredTechniques.append(t);
            r.attackTechniquesUncovered++;
        } else {
            r.attackTechniquesCovered++;
            for (const D3FENDCountermeasure& c : cms) {
                if (!coveredCms.contains(c.id)) {
                    coveredCms.insert(c.id);
                    tacticCounts[c.tactic]++;
                }
                for (const QString& e : c.sentinelEngineThatProvides.split('+', Qt::SkipEmptyParts))
                    coveredEngines.insert(e.trimmed());
            }
        }
    }
    r.d3fendCountermeasuresEngaged = coveredCms.size();
    r.sentinelEnginesEngaged = coveredEngines.size();
    r.coveragePercent = r.attackTechniquesQueried > 0 ?
        double(r.attackTechniquesCovered) / r.attackTechniquesQueried * 100.0 : 0.0;
    r.coverageScore = int(r.coveragePercent * 0.7 +
                            qMin(coveredEngines.size() * 3, 20) +
                            qMin(coveredCms.size() * 1, 10));
    if (r.coverageScore > 100) r.coverageScore = 100;
    r.enginesEngaged = coveredEngines.values();
    r.coverageByTactic = tacticCounts;
    {
        QMutexLocker lk(&m_mutex);
        const_cast<D3FENDMapper*>(this)->m_reportsGenerated++;
    }
    emit const_cast<D3FENDMapper*>(this)->coverageReportGenerated(r);
    return r;
}


QStringList D3FENDMapper::gapAnalysis(const QStringList& techniques) const
{
    QStringList gaps;
    for (const QString& t : techniques) {
        if (countermeasuresFor(t).isEmpty()) {
            gaps.append(t);
            emit const_cast<D3FENDMapper*>(this)->gapDetected(t);
        }
    }
    return gaps;
}


int D3FENDMapper::coverageScore(const QStringList& techniques) const
{
    return detailedCoverageReport(techniques).coverageScore;
}


QStringList D3FENDMapper::techniquesByTactic(DefendTactic tactic) const
{
    QMutexLocker lk(&m_mutex);
    return m_d3fendByTactic.value(tactic);
}


QStringList D3FENDMapper::techniquesByEngine(const QString& engine) const
{
    QMutexLocker lk(&m_mutex);
    return m_engineToD3fend.value(engine);
}


QStringList D3FENDMapper::enginesProviding(const QString& d3fendId) const
{
    QMutexLocker lk(&m_mutex);
    return m_d3fendById.value(d3fendId).sentinelEngines;
}


QStringList D3FENDMapper::attackTechniquesCountered(const QString& d3fendId) const
{
    QMutexLocker lk(&m_mutex);
    return m_d3fendById.value(d3fendId).counteredAttackTechniques;
}


QStringList D3FENDMapper::allMappedAttackTechniques() const
{
    QMutexLocker lk(&m_mutex);
    return m_attackToD3fend.keys();
}


QStringList D3FENDMapper::allDefendTechniques() const
{
    QMutexLocker lk(&m_mutex);
    return m_d3fendById.keys();
}


DefendTechnique D3FENDMapper::defendTechniqueById(const QString& d3fendId) const
{
    QMutexLocker lk(&m_mutex);
    return m_d3fendById.value(d3fendId);
}


QVariantMap D3FENDMapper::matrixCoverage() const
{
    QMutexLocker lk(&m_mutex);
    QVariantMap m;
    for (auto it = m_d3fendByTactic.constBegin(); it != m_d3fendByTactic.constEnd(); ++it) {
        m[d3fendTacticToString(it.key())] = it.value().size();
    }
    return m;
}


bool D3FENDMapper::addCustomMapping(const QString& attackTechnique, const QString& d3fendId,
                                       const QString& d3fendName, DefendTactic tactic,
                                       const QString& description, const QStringList& engines)
{
    {
        QMutexLocker lk(&m_mutex);
        D3FENDCountermeasure c;
        c.id = d3fendId;
        c.name = d3fendName;
        c.tactic = d3fendTacticToString(tactic);
        c.description = description;
        c.sentinelEngineThatProvides = engines.join(" + ");
        m_attackToD3fend[attackTechnique].append(c);
        if (!m_d3fendById.contains(d3fendId)) {
            DefendTechnique dt;
            dt.id = d3fendId;
            dt.name = d3fendName;
            dt.tactic = tactic;
            dt.tacticStr = c.tactic;
            dt.description = description;
            dt.sentinelEngines = engines;
            dt.implementationStatus = "custom";
            dt.lastUpdated = QDateTime::currentDateTimeUtc();
            m_d3fendById[d3fendId] = dt;
            m_d3fendByTactic[tactic].append(d3fendId);
            for (const QString& e : engines) m_engineToD3fend[e].append(d3fendId);
        }
        if (!m_d3fendById[d3fendId].counteredAttackTechniques.contains(attackTechnique))
            m_d3fendById[d3fendId].counteredAttackTechniques.append(attackTechnique);
        m_customMappingsAdded++;
    }
    recordCustomization("add_mapping",
        QString("ATT&CK %1 → D3FEND %2 (%3)").arg(attackTechnique, d3fendId, d3fendName));
    savePersistence();
    return true;
}


bool D3FENDMapper::removeCustomMapping(const QString& attackTechnique, const QString& d3fendId)
{
    QMutexLocker lk(&m_mutex);
    if (!m_attackToD3fend.contains(attackTechnique)) return false;
    QList<D3FENDCountermeasure>& list = m_attackToD3fend[attackTechnique];
    int before = list.size();
    list.erase(std::remove_if(list.begin(), list.end(),
        [&](const D3FENDCountermeasure& c){ return c.id == d3fendId; }), list.end());
    bool removed = list.size() < before;
    if (list.isEmpty()) m_attackToD3fend.remove(attackTechnique);
    lk.unlock();
    if (removed) {
        recordCustomization("remove_mapping",
            QString("ATT&CK %1 → D3FEND %2").arg(attackTechnique, d3fendId));
        savePersistence();
    }
    return removed;
}


int D3FENDMapper::loadFromJSONLD(const QString& path)
{
    QFile f(path);
    if (!f.open(QFile::ReadOnly)) {
        emit logMessage("WARN",
            QString("[D3FEND] Could not open knowledge graph at %1").arg(path));
        return 0;
    }
    QJsonDocument doc = QJsonDocument::fromJson(f.readAll());
    f.close();
    if (!doc.isObject() && !doc.isArray()) return 0;
    int imported = 0;
    QJsonArray graph;
    if (doc.isArray()) graph = doc.array();
    else                graph = doc.object().value("@graph").toArray();
    for (const QJsonValue& v : graph) {
        QJsonObject o = v.toObject();
        QString id = o.value("@id").toString();
        QString name = o.value("rdfs:label").toString();
        if (id.isEmpty() || name.isEmpty()) continue;
        QString tacticStr = o.value("tactic").toString();
        QString desc = o.value("description").toString();
        QJsonArray counters = o.value("counters").toArray();
        QStringList engines;
        for (const QJsonValue& ev : o.value("sentinel_engines").toArray()) engines.append(ev.toString());
        for (const QJsonValue& cv : counters) {
            QString attack = cv.toString();
            if (attack.isEmpty()) continue;
            addCustomMapping(attack, id, name, stringToTactic(tacticStr), desc, engines);
            imported++;
        }
    }
    emit logMessage("INFO",
        QString("[D3FEND] Imported %1 mappings from JSON-LD %2").arg(imported).arg(path));
    return imported;
}


bool D3FENDMapper::exportCoverageJSON(const QString& path, const QStringList& techniques) const
{
    CoverageReport r = detailedCoverageReport(techniques);
    QFileInfo fi(path);
    QDir().mkpath(fi.absolutePath());
    QFile f(path);
    if (!f.open(QFile::WriteOnly | QFile::Truncate | QFile::Text)) return false;
    QJsonObject root;
    root["generated_at"]                = r.generatedAt.toString(Qt::ISODate);
    root["attack_techniques_queried"]   = r.attackTechniquesQueried;
    root["attack_techniques_covered"]   = r.attackTechniquesCovered;
    root["attack_techniques_uncovered"] = r.attackTechniquesUncovered;
    root["d3fend_engaged"]              = r.d3fendCountermeasuresEngaged;
    root["sentinel_engines_engaged"]    = r.sentinelEnginesEngaged;
    root["coverage_percent"]            = r.coveragePercent;
    root["coverage_score"]              = r.coverageScore;
    root["uncovered_techniques"]        = QJsonArray::fromStringList(r.uncoveredTechniques);
    root["engines_engaged"]             = QJsonArray::fromStringList(r.enginesEngaged);
    QJsonObject byTactic;
    for (auto it = r.coverageByTactic.constBegin(); it != r.coverageByTactic.constEnd(); ++it)
        byTactic[it.key()] = it.value();
    root["coverage_by_tactic"]          = byTactic;
    f.write(QJsonDocument(root).toJson(QJsonDocument::Indented));
    f.close();
    return true;
}


bool D3FENDMapper::exportCoverageHTML(const QString& path, const QStringList& techniques) const
{
    CoverageReport r = detailedCoverageReport(techniques);
    QFileInfo fi(path);
    QDir().mkpath(fi.absolutePath());
    QFile f(path);
    if (!f.open(QFile::WriteOnly | QFile::Truncate | QFile::Text)) return false;
    QTextStream ts(&f);
    QString sevClass = r.coverageScore >= 80 ? "high" :
                          r.coverageScore >= 50 ? "medium" : "low";
    ts << "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\">\n";
    ts << "<title>SentinelFirewall D3FEND Coverage Report</title>\n";
    ts << "<style>\n";
    ts << "  body { font-family: -apple-system, sans-serif; max-width: 1100px; margin: 40px auto; padding: 0 20px; color: #222; }\n";
    ts << "  h1 { border-bottom: 2px solid #333; padding-bottom: 8px; }\n";
    ts << "  .score { font-size: 64px; font-weight: 600; text-align: center; padding: 30px; border-radius: 12px; margin: 20px 0; }\n";
    ts << "  .high   { background: #d4edda; color: #155724; }\n";
    ts << "  .medium { background: #fff3cd; color: #856404; }\n";
    ts << "  .low    { background: #f8d7da; color: #721c24; }\n";
    ts << "  table { border-collapse: collapse; width: 100%; margin: 20px 0; }\n";
    ts << "  th, td { border: 1px solid #ccc; padding: 10px; text-align: left; }\n";
    ts << "  th { background: #f4f4f4; }\n";
    ts << "  .gap { background: #fff3cd; }\n";
    ts << "  .footer { color: #888; margin-top: 40px; font-size: 12px; }\n";
    ts << "</style></head><body>\n";
    ts << "<h1>SentinelFirewall &mdash; D3FEND Coverage Report</h1>\n";
    ts << QString("<p>Generated %1</p>\n").arg(r.generatedAt.toString("yyyy-MM-dd HH:mm:ss UTC"));
    ts << QString("<div class=\"score %1\">%2 / 100</div>\n").arg(sevClass).arg(r.coverageScore);
    ts << "<h2>Summary</h2>\n<table>\n";
    ts << QString("<tr><th>ATT&amp;CK techniques queried</th><td>%1</td></tr>\n").arg(r.attackTechniquesQueried);
    ts << QString("<tr><th>Techniques with D3FEND coverage</th><td>%1</td></tr>\n").arg(r.attackTechniquesCovered);
    ts << QString("<tr><th>Techniques uncovered</th><td>%1</td></tr>\n").arg(r.attackTechniquesUncovered);
    ts << QString("<tr><th>Coverage percent</th><td>%1%</td></tr>\n").arg(r.coveragePercent, 0, 'f', 1);
    ts << QString("<tr><th>D3FEND countermeasures engaged</th><td>%1</td></tr>\n").arg(r.d3fendCountermeasuresEngaged);
    ts << QString("<tr><th>Sentinel engines engaged</th><td>%1</td></tr>\n").arg(r.sentinelEnginesEngaged);
    ts << "</table>\n";
    ts << "<h2>Coverage by D3FEND tactic</h2>\n<table>\n<tr><th>Tactic</th><th>Countermeasures engaged</th></tr>\n";
    for (auto it = r.coverageByTactic.constBegin(); it != r.coverageByTactic.constEnd(); ++it) {
        ts << QString("<tr><td>%1</td><td>%2</td></tr>\n").arg(it.key()).arg(it.value());
    }
    ts << "</table>\n";
    ts << "<h2>Sentinel engines engaged</h2>\n<p>";
    ts << r.enginesEngaged.join(", ");
    ts << "</p>\n";
    if (!r.uncoveredTechniques.isEmpty()) {
        ts << "<h2>Gap analysis &mdash; uncovered ATT&amp;CK techniques</h2>\n<table>\n";
        ts << "<tr><th>Technique</th><th>Status</th></tr>\n";
        for (const QString& t : r.uncoveredTechniques) {
            ts << QString("<tr class=\"gap\"><td>%1</td><td>No D3FEND mapping in current configuration</td></tr>\n").arg(t);
        }
        ts << "</table>\n";
    }
    ts << "<div class=\"footer\">SentinelFirewall v9.16 &mdash; D3FENDMapper</div>\n";
    ts << "</body></html>\n";
    f.close();
    return true;
}


bool D3FENDMapper::exportFullMapping(const QString& path) const
{
    QFileInfo fi(path);
    QDir().mkpath(fi.absolutePath());
    QFile f(path);
    if (!f.open(QFile::WriteOnly | QFile::Truncate | QFile::Text)) return false;
    QJsonObject root;
    QMutexLocker lk(&m_mutex);
    QJsonObject mappings;
    for (auto it = m_attackToD3fend.constBegin(); it != m_attackToD3fend.constEnd(); ++it) {
        QJsonArray list;
        for (const D3FENDCountermeasure& c : it.value()) {
            QJsonObject co;
            co["id"]          = c.id;
            co["name"]        = c.name;
            co["tactic"]      = c.tactic;
            co["description"] = c.description;
            co["engines"]     = c.sentinelEngineThatProvides;
            list.append(co);
        }
        mappings[it.key()] = list;
    }
    root["attack_to_d3fend"] = mappings;
    QJsonObject techniques;
    for (auto it = m_d3fendById.constBegin(); it != m_d3fendById.constEnd(); ++it) {
        const DefendTechnique& t = it.value();
        QJsonObject to;
        to["name"]                          = t.name;
        to["tactic"]                        = t.tacticStr;
        to["description"]                   = t.description;
        to["engines"]                       = QJsonArray::fromStringList(t.sentinelEngines);
        to["countered_attack_techniques"]   = QJsonArray::fromStringList(t.counteredAttackTechniques);
        to["status"]                        = t.implementationStatus;
        to["coverage_strength"]             = t.coverageStrength;
        techniques[it.key()] = to;
    }
    root["d3fend_techniques"] = techniques;
    f.write(QJsonDocument(root).toJson(QJsonDocument::Indented));
    f.close();
    return true;
}


bool D3FENDMapper::savePersistence()
{
    QFileInfo fi(m_persistencePath);
    QDir().mkpath(fi.absolutePath());
    QFile f(m_persistencePath + ".tmp");
    if (!f.open(QFile::WriteOnly | QFile::Truncate)) return false;
    QJsonObject root;
    QJsonObject customs;
    {
        QMutexLocker lk(&m_mutex);
        for (auto it = m_d3fendById.constBegin(); it != m_d3fendById.constEnd(); ++it) {
            if (it.value().implementationStatus != "custom") continue;
            const DefendTechnique& t = it.value();
            QJsonObject to;
            to["name"]        = t.name;
            to["tactic"]      = t.tacticStr;
            to["description"] = t.description;
            to["engines"]     = QJsonArray::fromStringList(t.sentinelEngines);
            to["countered"]   = QJsonArray::fromStringList(t.counteredAttackTechniques);
            to["last_updated"] = t.lastUpdated.toString(Qt::ISODate);
            customs[it.key()] = to;
        }
    }
    root["custom_mappings"] = customs;
    f.write(QJsonDocument(root).toJson(QJsonDocument::Indented));
    f.flush();
    f.close();
    QFile::remove(m_persistencePath);
    QFile::rename(m_persistencePath + ".tmp", m_persistencePath);
    return true;
}


bool D3FENDMapper::loadPersistence()
{
    QFile f(m_persistencePath);
    if (!f.open(QFile::ReadOnly)) return false;
    QJsonDocument doc = QJsonDocument::fromJson(f.readAll());
    f.close();
    if (!doc.isObject()) return false;
    QJsonObject customs = doc.object().value("custom_mappings").toObject();
    int loaded = 0;
    for (auto it = customs.constBegin(); it != customs.constEnd(); ++it) {
        QString id = it.key();
        QJsonObject to = it.value().toObject();
        QString name = to.value("name").toString();
        DefendTactic tactic = stringToTactic(to.value("tactic").toString());
        QString desc = to.value("description").toString();
        QStringList engines;
        for (const QJsonValue& v : to.value("engines").toArray()) engines.append(v.toString());
        for (const QJsonValue& av : to.value("countered").toArray()) {
            addCustomMapping(av.toString(), id, name, tactic, desc, engines);
            loaded++;
        }
    }
    if (loaded > 0) {
        emit logMessage("INFO",
            QString("[D3FEND] Loaded %1 custom mappings from %2").arg(loaded).arg(m_persistencePath));
    }
    return loaded > 0;
}


void D3FENDMapper::recordCustomization(const QString& action, const QString& details)
{
    if (!m_timeline) return;
    QHash<QString, QString> meta;
    meta["action"] = action;
    m_timeline->recordEvent("D3FENDMapper", "d3fend_customization", "INFO",
        "system", "d3fend_mapping", details, meta);
}


QVariantMap D3FENDMapper::postExploitCoverage() const
{
    QVariantMap m;
    if (!m_postExploit) {
        m["status"] = "PostExploitLogger not wired";
        return m;
    }
    QList<PostExploitFinding> findings = m_postExploit->allFindings();
    QStringList techniques;
    QSet<QString> seenSet;
    for (const PostExploitFinding& f : findings) {
        for (const QString& t : f.mitreTechniques) {
            if (!seenSet.contains(t)) { seenSet.insert(t); techniques.append(t); }
        }
    }
    if (techniques.isEmpty()) {
        m["total_findings"] = findings.size();
        m["unique_techniques"] = 0;
        m["coverage_score"] = 0;
        return m;
    }
    CoverageReport r = detailedCoverageReport(techniques);
    m["total_findings"]               = findings.size();
    m["unique_techniques"]            = techniques.size();
    m["techniques_with_coverage"]     = r.attackTechniquesCovered;
    m["techniques_uncovered"]         = r.attackTechniquesUncovered;
    m["coverage_percent"]             = r.coveragePercent;
    m["coverage_score"]               = r.coverageScore;
    m["d3fend_engaged"]               = r.d3fendCountermeasuresEngaged;
    m["engines_engaged"]              = r.sentinelEnginesEngaged;
    m["uncovered_techniques"]         = r.uncoveredTechniques;
    return m;
}


void D3FENDMapper::start()
{
    if (m_running) return;
    m_running = true;
    QFileInfo fi(m_persistencePath);
    QDir().mkpath(fi.absolutePath());
    loadPersistence();
    if (!m_knowledgeGraphPath.isEmpty() && QFile::exists(m_knowledgeGraphPath)) {
        loadFromJSONLD(m_knowledgeGraphPath);
    }
    int totalCms = 0;
    for (auto it = m_attackToD3fend.constBegin(); it != m_attackToD3fend.constEnd(); ++it)
        totalCms += it.value().size();
    emit logMessage("INFO",
        QString("[D3FEND] Started - %1 ATT&CK techniques mapped, %2 D3FEND techniques, "
                "%3 total countermeasure mappings, %4 tactics, persistence=%5")
            .arg(m_attackToD3fend.size()).arg(m_d3fendById.size())
            .arg(totalCms).arg(m_d3fendByTactic.size())
            .arg(m_persistencePath));
}


void D3FENDMapper::stop()
{
    if (!m_running) return;
    m_running = false;
    savePersistence();
}


QVariantMap D3FENDMapper::stats() const
{
    QMutexLocker lk(&m_mutex);
    int totalCms = 0;
    for (auto it = m_attackToD3fend.constBegin(); it != m_attackToD3fend.constEnd(); ++it)
        totalCms += it.value().size();
    QVariantMap m;
    m["attack_techniques_mapped"] = m_attackToD3fend.size();
    m["d3fend_techniques"]        = m_d3fendById.size();
    m["d3fend_countermeasures"]   = totalCms;
    m["tactics_covered"]          = m_d3fendByTactic.size();
    m["engines_referenced"]       = m_engineToD3fend.size();
    m["reports_generated"]        = (qulonglong)m_reportsGenerated;
    m["lookups_performed"]        = (qulonglong)m_lookupsPerformed;
    m["custom_mappings_added"]    = (qulonglong)m_customMappingsAdded;

    QVariantMap byTactic;
    for (auto it = m_d3fendByTactic.constBegin(); it != m_d3fendByTactic.constEnd(); ++it) {
        byTactic[d3fendTacticToString(it.key())] = it.value().size();
    }
    m["d3fend_by_tactic"] = byTactic;
    return m;
}
